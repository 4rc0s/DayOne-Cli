//! Linux master-key storage.
//!
//! The key goes to the freedesktop Secret Service (GNOME Keyring, KWallet,
//! oo7), which keeps it across reboots. The kernel keyring (keyutils), which
//! a reboot clears, is used only when no Secret Service is reachable, or when
//! one is reachable but refuses the operation (for example a locked keyring
//! whose unlock prompt was dismissed). A key that an earlier version stored in
//! the kernel keyring moves to the Secret Service the first time it's read.

use keyring_core::api::CredentialStoreApi;
use keyring_core::{Entry, Error};

use super::{MASTER_KEY_SERVICE, map_keyring_error};
use crate::store::StoreResult;

/// One place a master key can live, keyed by account.
trait KeyBackend {
    fn get(&self, account: &str) -> keyring_core::Result<Option<String>>;
    fn set(&self, account: &str, master_key: &str) -> keyring_core::Result<()>;
    fn delete(&self, account: &str) -> keyring_core::Result<()>;
}

/// A keyring-core store, opened fresh for each operation.
struct StoreBackend<F: Fn(&str) -> keyring_core::Result<Entry>>(F);

impl<F: Fn(&str) -> keyring_core::Result<Entry>> KeyBackend for StoreBackend<F> {
    fn get(&self, account: &str) -> keyring_core::Result<Option<String>> {
        match (self.0)(account)?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(Error::NoEntry) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn set(&self, account: &str, master_key: &str) -> keyring_core::Result<()> {
        (self.0)(account)?.set_password(master_key)
    }

    fn delete(&self, account: &str) -> keyring_core::Result<()> {
        match (self.0)(account)?.delete_credential() {
            Ok(()) | Err(Error::NoEntry) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

fn keyutils_entry(account: &str) -> keyring_core::Result<Entry> {
    let store = linux_keyutils_keyring_store::Store::new_with_configuration(
        // Match keyring 3's credential names so existing keys remain accessible.
        &std::collections::HashMap::from([("prefix", "keyring-rs:")]),
    )?;
    store.build(MASTER_KEY_SERVICE, account, None)
}

/// The Secret Service backend, or `None` when no Secret Service is reachable
/// (no session bus, or nothing provides `org.freedesktop.secrets`).
fn secret_service() -> Option<impl KeyBackend> {
    let store = zbus_secret_service_keyring_store::Store::new().ok()?;
    Some(StoreBackend(move |account: &str| {
        store.build(MASTER_KEY_SERVICE, account, None)
    }))
}

pub(super) fn set_master_key(account: &str, master_key: &str) -> StoreResult<()> {
    set_with(
        secret_service().as_ref(),
        &StoreBackend(keyutils_entry),
        account,
        master_key,
    )
    .map_err(|err| map_keyring_error(err, false))
}

pub(super) fn get_master_key(account: &str) -> StoreResult<Option<String>> {
    get_with(
        secret_service().as_ref(),
        &StoreBackend(keyutils_entry),
        account,
    )
    .map_err(|err| map_keyring_error(err, false))
}

pub(super) fn delete_master_key(account: &str) -> StoreResult<()> {
    delete_with(
        secret_service().as_ref(),
        &StoreBackend(keyutils_entry),
        account,
    )
    .map_err(|err| map_keyring_error(err, false))
}

fn set_with(
    secret_service: Option<&impl KeyBackend>,
    keyutils: &impl KeyBackend,
    account: &str,
    master_key: &str,
) -> keyring_core::Result<()> {
    if let Some(ss) = secret_service
        && ss.set(account, master_key).is_ok()
    {
        // A copy left in the kernel keyring would go stale.
        let _ = keyutils.delete(account);
        return Ok(());
    }
    keyutils.set(account, master_key)
}

fn get_with(
    secret_service: Option<&impl KeyBackend>,
    keyutils: &impl KeyBackend,
    account: &str,
) -> keyring_core::Result<Option<String>> {
    let Some(ss) = secret_service else {
        return keyutils.get(account);
    };
    match ss.get(account) {
        Ok(Some(value)) => Ok(Some(value)),
        Ok(None) => {
            let Some(value) = keyutils.get(account)? else {
                return Ok(None);
            };
            // Stored by an earlier version or by a fallback write: move it
            // to the Secret Service so it survives the next reboot.
            if ss.set(account, &value).is_ok() {
                let _ = keyutils.delete(account);
            }
            Ok(Some(value))
        }
        // Reachable but refused (say, locked and the prompt dismissed): a
        // fallback write may have put the key in the kernel keyring. If not,
        // report why the Secret Service failed, not a missing key.
        Err(ss_err) => match keyutils.get(account) {
            Ok(Some(value)) => Ok(Some(value)),
            _ => Err(ss_err),
        },
    }
}

fn delete_with(
    secret_service: Option<&impl KeyBackend>,
    keyutils: &impl KeyBackend,
    account: &str,
) -> keyring_core::Result<()> {
    let ss_result = secret_service.map_or(Ok(()), |ss| ss.delete(account));
    let keyutils_result = keyutils.delete(account);
    ss_result.and(keyutils_result)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use super::*;

    /// An in-memory backend that can be made to refuse every operation.
    #[derive(Default)]
    struct FakeBackend {
        values: RefCell<HashMap<String, String>>,
        refuse: bool,
    }

    impl FakeBackend {
        fn refusing() -> Self {
            Self {
                refuse: true,
                ..Self::default()
            }
        }

        fn with(account: &str, value: &str) -> Self {
            let backend = Self::default();
            backend
                .values
                .borrow_mut()
                .insert(account.to_owned(), value.to_owned());
            backend
        }

        fn holds(&self, account: &str) -> Option<String> {
            self.values.borrow().get(account).cloned()
        }

        fn refused() -> Error {
            Error::NoStorageAccess(Box::new(std::io::Error::other("locked")))
        }
    }

    impl KeyBackend for FakeBackend {
        fn get(&self, account: &str) -> keyring_core::Result<Option<String>> {
            if self.refuse {
                return Err(Self::refused());
            }
            Ok(self.holds(account))
        }

        fn set(&self, account: &str, master_key: &str) -> keyring_core::Result<()> {
            if self.refuse {
                return Err(Self::refused());
            }
            self.values
                .borrow_mut()
                .insert(account.to_owned(), master_key.to_owned());
            Ok(())
        }

        fn delete(&self, account: &str) -> keyring_core::Result<()> {
            if self.refuse {
                return Err(Self::refused());
            }
            self.values.borrow_mut().remove(account);
            Ok(())
        }
    }

    const ACCOUNT: &str = "master-key:test";

    #[test]
    fn set_prefers_secret_service_and_clears_kernel_copy() {
        let ss = FakeBackend::default();
        let keyutils = FakeBackend::with(ACCOUNT, "old");
        set_with(Some(&ss), &keyutils, ACCOUNT, "new").unwrap();
        assert_eq!(ss.holds(ACCOUNT).as_deref(), Some("new"));
        assert_eq!(keyutils.holds(ACCOUNT), None);
    }

    #[test]
    fn set_falls_back_to_kernel_keyring() {
        let keyutils = FakeBackend::default();
        set_with(None::<&FakeBackend>, &keyutils, ACCOUNT, "k").unwrap();
        assert_eq!(keyutils.holds(ACCOUNT).as_deref(), Some("k"));

        let keyutils = FakeBackend::default();
        set_with(Some(&FakeBackend::refusing()), &keyutils, ACCOUNT, "k").unwrap();
        assert_eq!(keyutils.holds(ACCOUNT).as_deref(), Some("k"));
    }

    #[test]
    fn get_moves_a_kernel_keyring_key_to_secret_service() {
        let ss = FakeBackend::default();
        let keyutils = FakeBackend::with(ACCOUNT, "k");
        assert_eq!(
            get_with(Some(&ss), &keyutils, ACCOUNT).unwrap().as_deref(),
            Some("k")
        );
        assert_eq!(ss.holds(ACCOUNT).as_deref(), Some("k"));
        assert_eq!(keyutils.holds(ACCOUNT), None);
    }

    #[test]
    fn get_without_secret_service_reads_kernel_keyring() {
        let keyutils = FakeBackend::with(ACCOUNT, "k");
        let value = get_with(None::<&FakeBackend>, &keyutils, ACCOUNT).unwrap();
        assert_eq!(value.as_deref(), Some("k"));
        assert_eq!(
            get_with(None::<&FakeBackend>, &FakeBackend::default(), ACCOUNT).unwrap(),
            None
        );
    }

    #[test]
    fn get_from_refusing_secret_service_uses_kernel_copy_or_reports_why() {
        let refusing = FakeBackend::refusing();
        let keyutils = FakeBackend::with(ACCOUNT, "k");
        let value = get_with(Some(&refusing), &keyutils, ACCOUNT).unwrap();
        assert_eq!(value.as_deref(), Some("k"));

        let err = get_with(Some(&refusing), &FakeBackend::default(), ACCOUNT).unwrap_err();
        assert!(matches!(err, Error::NoStorageAccess(_)));
    }

    #[test]
    fn get_reports_missing_key_as_none() {
        let value = get_with(
            Some(&FakeBackend::default()),
            &FakeBackend::default(),
            ACCOUNT,
        );
        assert_eq!(value.unwrap(), None);
    }

    #[test]
    fn delete_clears_both_backends() {
        let ss = FakeBackend::with(ACCOUNT, "k");
        let keyutils = FakeBackend::with(ACCOUNT, "k");
        delete_with(Some(&ss), &keyutils, ACCOUNT).unwrap();
        assert_eq!(ss.holds(ACCOUNT), None);
        assert_eq!(keyutils.holds(ACCOUNT), None);
    }

    /// Uses the real Secret Service and kernel keyring of the session running
    /// the tests, with a throwaway account it deletes again. Opt-in:
    /// `cargo test -- --ignored real_keyrings`
    #[test]
    #[ignore = "writes to the session's real Secret Service and kernel keyring"]
    fn real_keyrings_move_a_kernel_key_to_secret_service() {
        let account = format!(
            "master-key:dayone-cli-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ss = secret_service().expect("a Secret Service should be reachable");
        let keyutils = StoreBackend(keyutils_entry);

        // As an earlier version left it: only in the kernel keyring.
        keyutils.set(&account, "kernel-key").unwrap();
        assert_eq!(ss.get(&account).unwrap(), None);

        let read = get_master_key(&account);
        let moved_to_ss = ss.get(&account);
        let left_in_kernel = keyutils.get(&account);
        delete_master_key(&account).expect("cleanup should delete both copies");

        assert_eq!(read.unwrap().as_deref(), Some("kernel-key"));
        assert_eq!(moved_to_ss.unwrap().as_deref(), Some("kernel-key"));
        assert_eq!(left_in_kernel.unwrap(), None);
        assert_eq!(ss.get(&account).unwrap(), None);
        assert_eq!(keyutils.get(&account).unwrap(), None);

        // A fresh write goes to the Secret Service and reads back.
        set_master_key(&account, "fresh-key").unwrap();
        let stored = ss.get(&account);
        let read = get_master_key(&account);
        delete_master_key(&account).expect("cleanup should delete both copies");
        assert_eq!(stored.unwrap().as_deref(), Some("fresh-key"));
        assert_eq!(read.unwrap().as_deref(), Some("fresh-key"));
    }
}
