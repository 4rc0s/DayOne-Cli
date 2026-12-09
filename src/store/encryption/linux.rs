//! Linux master-key storage.
//!
//! The key goes to the freedesktop Secret Service (GNOME Keyring, KWallet,
//! oo7), which keeps it across reboots. The kernel keyring (keyutils), which
//! a reboot clears, is used only when no Secret Service is reachable, when the
//! login keyring is locked and nobody is at a terminal to unlock it, or when
//! the Secret Service refuses the operation. A key that an earlier version
//! stored in the kernel keyring moves to the Secret Service the first time
//! it's read.
//!
//! The lock state is checked before every operation instead of relying on
//! the Secret Service to prompt: oo7 can't search a locked keyring (it
//! returns no items, so a stored key looks missing), and writing to a locked
//! keyring waits on an unlock dialog, which a scheduled sync must not do.

use keyring_core::api::CredentialStoreApi;
use keyring_core::{Entry, Error};
use secret_service::EncryptionType;
use secret_service::blocking::SecretService as SecretServiceClient;

use super::{MASTER_KEY_SERVICE, keychain_interaction_is_available, map_keyring_error};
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

/// What the Secret Service can do for this operation.
enum SecretService<B> {
    /// No session bus, or nothing provides `org.freedesktop.secrets`.
    Unreachable,
    /// The login keyring is locked, and either nobody can answer an unlock
    /// prompt or the prompt was dismissed.
    Locked,
    Ready(B),
}

fn keyutils_entry(account: &str) -> keyring_core::Result<Entry> {
    let store = linux_keyutils_keyring_store::Store::new_with_configuration(
        // Match keyring 3's credential names so existing keys remain accessible.
        &std::collections::HashMap::from([("prefix", "keyring-rs:")]),
    )?;
    store.build(MASTER_KEY_SERVICE, account, None)
}

fn open_secret_service() -> SecretService<impl KeyBackend> {
    let Ok(store) = zbus_secret_service_keyring_store::Store::new() else {
        return SecretService::Unreachable;
    };
    if !login_keyring_usable(keychain_interaction_is_available()) {
        return SecretService::Locked;
    }
    SecretService::Ready(StoreBackend(move |account: &str| {
        store.build(MASTER_KEY_SERVICE, account, None)
    }))
}

/// Whether the default (login) collection is unlocked, unlocking it first
/// when someone is at a terminal to answer the prompt. If the lock state
/// can't be read (for example no default collection exists yet), the store's
/// own behaviour applies.
fn login_keyring_usable(can_prompt: bool) -> bool {
    // Plain: no secret crosses this connection, so skip the key exchange.
    let Ok(client) = SecretServiceClient::connect(EncryptionType::Plain) else {
        return true;
    };
    let Ok(collection) = client.get_default_collection() else {
        return true;
    };
    match collection.is_locked() {
        Ok(false) | Err(_) => true,
        Ok(true) => can_prompt && collection.unlock().is_ok(),
    }
}

fn locked_error() -> Error {
    Error::NoStorageAccess(
        "the login keyring is locked. Unlock it (log in with your password, or open a \
         program that uses it, such as Passwords and Keys), then retry"
            .into(),
    )
}

pub(super) fn set_master_key(account: &str, master_key: &str) -> StoreResult<()> {
    set_with(
        &open_secret_service(),
        &StoreBackend(keyutils_entry),
        account,
        master_key,
    )
    .map_err(|err| map_keyring_error(err, false))
}

pub(super) fn get_master_key(account: &str) -> StoreResult<Option<String>> {
    get_with(
        &open_secret_service(),
        &StoreBackend(keyutils_entry),
        account,
    )
    .map_err(|err| map_keyring_error(err, false))
}

pub(super) fn delete_master_key(account: &str) -> StoreResult<()> {
    delete_with(
        &open_secret_service(),
        &StoreBackend(keyutils_entry),
        account,
    )
    .map_err(|err| map_keyring_error(err, false))
}

fn set_with(
    secret_service: &SecretService<impl KeyBackend>,
    keyutils: &impl KeyBackend,
    account: &str,
    master_key: &str,
) -> keyring_core::Result<()> {
    if let SecretService::Ready(ss) = secret_service
        && ss.set(account, master_key).is_ok()
    {
        // A copy left in the kernel keyring would go stale.
        let _ = keyutils.delete(account);
        return Ok(());
    }
    keyutils.set(account, master_key)
}

fn get_with(
    secret_service: &SecretService<impl KeyBackend>,
    keyutils: &impl KeyBackend,
    account: &str,
) -> keyring_core::Result<Option<String>> {
    let ss = match secret_service {
        SecretService::Unreachable => return keyutils.get(account),
        // The key may be in the kernel keyring from a fallback write or an
        // earlier version. If not, say the keyring is locked: the key is
        // probably there, and a missing-key error would send people to
        // `auth key-set` for nothing.
        SecretService::Locked => {
            return match keyutils.get(account)? {
                Some(value) => Ok(Some(value)),
                None => Err(locked_error()),
            };
        }
        SecretService::Ready(ss) => ss,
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
        // Reachable but refused: a fallback write may have put the key in
        // the kernel keyring. If not, report why the Secret Service failed,
        // not a missing key.
        Err(ss_err) => match keyutils.get(account) {
            Ok(Some(value)) => Ok(Some(value)),
            _ => Err(ss_err),
        },
    }
}

fn delete_with(
    secret_service: &SecretService<impl KeyBackend>,
    keyutils: &impl KeyBackend,
    account: &str,
) -> keyring_core::Result<()> {
    let ss_result = match secret_service {
        SecretService::Ready(ss) => ss.delete(account),
        SecretService::Unreachable => Ok(()),
        // Can't reach the copy in a locked keyring; say so.
        SecretService::Locked => Err(locked_error()),
    };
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

    impl<B: KeyBackend> KeyBackend for &B {
        fn get(&self, account: &str) -> keyring_core::Result<Option<String>> {
            (**self).get(account)
        }
        fn set(&self, account: &str, master_key: &str) -> keyring_core::Result<()> {
            (**self).set(account, master_key)
        }
        fn delete(&self, account: &str) -> keyring_core::Result<()> {
            (**self).delete(account)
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
        set_with(&SecretService::Ready(&ss), &keyutils, ACCOUNT, "new").unwrap();
        assert_eq!(ss.holds(ACCOUNT).as_deref(), Some("new"));
        assert_eq!(keyutils.holds(ACCOUNT), None);
    }

    #[test]
    fn set_falls_back_to_kernel_keyring() {
        let keyutils = FakeBackend::default();
        set_with(
            &SecretService::<&FakeBackend>::Unreachable,
            &keyutils,
            ACCOUNT,
            "k",
        )
        .unwrap();
        assert_eq!(keyutils.holds(ACCOUNT).as_deref(), Some("k"));

        let keyutils = FakeBackend::default();
        set_with(
            &SecretService::Ready(&FakeBackend::refusing()),
            &keyutils,
            ACCOUNT,
            "k",
        )
        .unwrap();
        assert_eq!(keyutils.holds(ACCOUNT).as_deref(), Some("k"));
    }

    #[test]
    fn get_moves_a_kernel_keyring_key_to_secret_service() {
        let ss = FakeBackend::default();
        let keyutils = FakeBackend::with(ACCOUNT, "k");
        assert_eq!(
            get_with(&SecretService::Ready(&ss), &keyutils, ACCOUNT)
                .unwrap()
                .as_deref(),
            Some("k")
        );
        assert_eq!(ss.holds(ACCOUNT).as_deref(), Some("k"));
        assert_eq!(keyutils.holds(ACCOUNT), None);
    }

    #[test]
    fn get_without_secret_service_reads_kernel_keyring() {
        let keyutils = FakeBackend::with(ACCOUNT, "k");
        let value = get_with(
            &SecretService::<&FakeBackend>::Unreachable,
            &keyutils,
            ACCOUNT,
        )
        .unwrap();
        assert_eq!(value.as_deref(), Some("k"));
        assert_eq!(
            get_with(
                &SecretService::<&FakeBackend>::Unreachable,
                &FakeBackend::default(),
                ACCOUNT
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn get_from_refusing_secret_service_uses_kernel_copy_or_reports_why() {
        let refusing = FakeBackend::refusing();
        let keyutils = FakeBackend::with(ACCOUNT, "k");
        let value = get_with(&SecretService::Ready(&refusing), &keyutils, ACCOUNT).unwrap();
        assert_eq!(value.as_deref(), Some("k"));

        let err = get_with(
            &SecretService::Ready(&refusing),
            &FakeBackend::default(),
            ACCOUNT,
        )
        .unwrap_err();
        assert!(matches!(err, Error::NoStorageAccess(_)));
    }

    #[test]
    fn get_reports_missing_key_as_none() {
        let value = get_with(
            &SecretService::Ready(&FakeBackend::default()),
            &FakeBackend::default(),
            ACCOUNT,
        );
        assert_eq!(value.unwrap(), None);
    }

    #[test]
    fn delete_clears_both_backends() {
        let ss = FakeBackend::with(ACCOUNT, "k");
        let keyutils = FakeBackend::with(ACCOUNT, "k");
        delete_with(&SecretService::Ready(&ss), &keyutils, ACCOUNT).unwrap();
        assert_eq!(ss.holds(ACCOUNT), None);
        assert_eq!(keyutils.holds(ACCOUNT), None);
    }

    const LOCKED: SecretService<&FakeBackend> = SecretService::Locked;

    #[test]
    fn locked_keyring_reads_kernel_copy_or_says_locked() {
        let keyutils = FakeBackend::with(ACCOUNT, "k");
        let value = get_with(&LOCKED, &keyutils, ACCOUNT).unwrap();
        assert_eq!(value.as_deref(), Some("k"));

        let err = get_with(&LOCKED, &FakeBackend::default(), ACCOUNT).unwrap_err();
        assert!(
            matches!(&err, Error::NoStorageAccess(cause) if cause.to_string().contains("locked")),
            "{err:?}"
        );
    }

    #[test]
    fn locked_keyring_writes_go_to_kernel_keyring() {
        let keyutils = FakeBackend::default();
        set_with(&LOCKED, &keyutils, ACCOUNT, "k").unwrap();
        assert_eq!(keyutils.holds(ACCOUNT).as_deref(), Some("k"));
    }

    #[test]
    fn locked_keyring_delete_clears_kernel_copy_and_says_locked() {
        let keyutils = FakeBackend::with(ACCOUNT, "k");
        assert!(delete_with(&LOCKED, &keyutils, ACCOUNT).is_err());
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
        let SecretService::Ready(ss) = open_secret_service() else {
            panic!("an unlocked Secret Service should be reachable");
        };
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
