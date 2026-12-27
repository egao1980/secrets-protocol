# secrets-protocol

Lispy **CLOS** secrets API for [cl-stack](https://github.com/egao1980/cl-stack) — CSPRNG, tokens, constant-time compare, UUID, password KDFs.

| System | Role | Repo |
|--------|------|------|
| `secrets-protocol` (`stack-secrets`) | Protocol / API | this repo |
| `secrets-protocol/store` | `secret-ref` + `resolve-secret` (material never lives on the ref) | this repo |
| `secrets-protocol/os-store` | The operating system's secret store: macOS Keychain, Windows Credential Manager, libsecret | this repo |
| `secrets-protocol/otp` | One-time passwords: HOTP (RFC 4226), TOTP (RFC 6238), `otpauth://` URIs | this repo |
| `crypto-backend-ironclad` | Optional backend with password hashing (Argon2id/Argon2i/PBKDF2) | [`egao1980/crypto-backend-ironclad`](https://github.com/egao1980/crypto-backend-ironclad) |

## Random bytes and tokens

Loading `secrets-protocol` in a fresh image installs a backend that uses the
operating system's cryptographic random source. `random-bytes` returns exactly
the requested number of octets, including zero. Tokens and UUIDs use the same
backend. If the OS cannot supply the bytes, the call signals `secrets-error`.
It never substitutes a weaker generator or returns partial output.

Bind `*secrets-backend*` to select a backend dynamically. Binding it to
`nil` uses the OS for random bytes, tokens and UUIDs. Pass `:backend` to
override the binding for one call. Explicit `:backend nil` disables random
generation and signals `secrets-error` when the call needs random bytes.
The built-in backend also signals `secrets-error` for password operations.
There are no new restarts. Load `crypto-backend-ironclad` to install its
backend for both secrets and [crypto](https://github.com/egao1980/crypto-protocol).

```lisp
(asdf:load-system "secrets-protocol")

(stack-secrets:token-hex 32)
(stack-secrets:token-urlsafe 32)
(stack-secrets:uuid :version :v4)

(asdf:load-system "crypto-backend-ironclad")
(let ((h (stack-secrets:hash-password "s3cret")))
  (stack-secrets:verify-password "s3cret" h))
```

`secrets-protocol/store` adds `secret-ref` (name, key, inject `:env` or `:file`) and `resolve-secret`. Material is never stored on the ref. A missing secret signals `secrets-error` with restart `use-value`. `in-memory-secret-store` is for tests.

```lisp
(asdf:load-system "secrets-protocol/store")
(let* ((store (stack-secrets:make-in-memory-secret-store
               :secrets '(("svc" "api-key" "s3cret"))))
       (ref (stack-secrets:make-secret-ref :name "svc" :key "api-key")))
  (stack-secrets:resolve-secret store ref))
```

Offline demo (journal the ref, not the material):

```bash
sbcl --load examples/store.lisp
```

## The operating system's secret store

`secrets-protocol/os-store` keeps secrets where the desktop does: the login
Keychain on macOS, Credential Manager on Windows, the Secret Service (GNOME
Keyring, KWallet) through libsecret on Linux.

```lisp
(asdf:load-system "secrets-protocol/os-store")

(defvar *store* (stack-secrets:make-os-secret-store))
(stack-secrets:put-secret *store* "my-app" "api-key" "s3cret")
(stack-secrets:find-secret *store* "my-app" "api-key")   ; "s3cret", or NIL
(stack-secrets:list-secrets *store* "my-app")            ; secret-refs, no material
(stack-secrets:delete-secret *store* "my-app" "api-key") ; T
```

- The name is the service and the key the account, so `security
  find-generic-password`, Credential Manager and `secret-tool` show the entries.
- `resolve-secret` works on every store and has the `use-value` restart.
- The OS may ask the user to unlock the store or to allow the access. With
  `(make-os-secret-store :prompt nil)` it never asks.
- `secret-store-unavailable` (a `secrets-error`): locked, no session, libsecret not
  installed, or the user would have to be asked.
- macOS ties an entry to the program that wrote it: another program, another Lisp
  binary too, makes it ask.
- Windows holds at most 2560 octets per entry and ignores case: a key that differs
  only in case from a stored one is refused.
- libsecret cannot store a NUL character.

A new store has methods on `find-secret`, `put-secret`, `delete-secret` and
`list-secrets`.

## One-time passwords

`secrets-protocol/otp` works with authenticator apps. No backend is needed.

```lisp
(asdf:load-system "secrets-protocol/otp")

;; enrolment: one secret per user, shown as a QR code of the URI
(defvar *secret* (stack-secrets:make-otp-secret))
(stack-secrets:otpauth-uri *secret* :account "al@example.com" :issuer "Example")
;; "otpauth://totp/Example:al%40example.com?secret=...&issuer=Example"

;; login: the matching time step, or NIL
(let ((step (stack-secrets:verify-totp *secret* typed-code :after last-step)))
  (when step (save-last-step step)))
```

- `totp` / `hotp` give the code as a string. A secret is octets or base32
  (spaces, hyphens, lower case and missing padding are fine).
- `:digits` 6 (default) to 8, `:algorithm` `:sha1` (default), `:sha256` or
  `:sha512`, `:period` 30 seconds.
- `verify-totp` accepts one step of clock drift each way (`:window`). Store its
  value and pass it as `:after`: the same code is not accepted twice.
- `verify-hotp` returns the matching counter, from the stored one to
  `:look-ahead` further. Store the value plus one.
- A malformed code is NIL. Comparison is constant-time. Limiting the attempts per
  user is up to the caller.
- `parse-otpauth-uri` returns the secret's octets and a plist with the other
  arguments of `otpauth-uri`. A bad secret or URI signals `secrets-error`, whose
  text does not quote the URI.

Tests: the RFC 4226 and RFC 6238 vectors, and codes and URIs from pyotp
(`tests/pyotp/generate.py`).

## 0.6.0

- `secrets-protocol/os-store` (above) and `secret-store-unavailable`.
- `find-secret`, `delete-secret` and `list-secrets` on every store.
  `resolve-secret` is now a method on `secret-store` that calls `find-secret`.

## 0.5.0

- `secrets-protocol/otp` (above).
- `constant-time-equal` takes strings too, compared as UTF-8. A string that has no
  UTF-8 form signals `encoding-protocol:encoding-error`.
- `secrets-error-cause`: the condition behind a `secrets-error`, or NIL. Set when
  `/dev/urandom` cannot be read.
- The `use-value` restart of `resolve-secret` reads the typed line as a string.
  It was read as Lisp.
- Removed: `secrets-verify-error` (never signalled; `verify-password` returns NIL
  on a mismatch) and the internal alias `%uuid-string`.

## 0.2.0

- `hash-password` defaults to `:argon2id` (RFC 9106). Needs a backend that
  has it: crypto-backend-ironclad 0.5.0 or later. Hashes written with the old
  `:argon2i` default (or `:pbkdf2`) still verify.
- `password-needs-rehash`: T when a stored hash is weaker than what
  `hash-password` writes now. Backends implement
  `backend-password-needs-rehash`; one without it signals `secrets-error`.

  ```lisp
  (when (stack-secrets:verify-password pw stored)
    (when (stack-secrets:password-needs-rehash stored)
      (save-hash (stack-secrets:hash-password pw)))
    :ok)
  ```
- UUID v7: seconds and milliseconds come from one clock
  (`datetime-protocol:now`), and the timestamp never goes below one issued
  before (RFC 9562 6.2). Before, it stepped back by up to a second, every second.
- `uuid-string` (16 octets → canonical string) and `make-uuid-v4` are exported
  for backends; `backend-uuid` has a default method on `secrets-backend`
  built on `backend-random-bytes`.
- String passwords are UTF-8 encoded through encoding-protocol (babel no
  longer needed).
- New dependencies: datetime-protocol, atomic-protocol.

## License

MIT
