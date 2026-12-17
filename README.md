# secrets-protocol

Lispy **CLOS** secrets API for [cl-stack](https://github.com/egao1980/cl-stack) — CSPRNG, tokens, constant-time compare, UUID, password KDFs.

| System | Role | Repo |
|--------|------|------|
| `secrets-protocol` (`stack-secrets`) | Protocol / API | this repo |
| `secrets-protocol/store` | `secret-ref` + `resolve-secret` (material never lives on the ref) | this repo |
| `crypto-backend-ironclad` | Default backend (Ironclad CSPRNG + uuid + Argon2id/Argon2i/PBKDF2) | [`egao1980/crypto-backend-ironclad`](https://github.com/egao1980/crypto-backend-ironclad) |

Digests/AEAD live in [`crypto-protocol`](https://github.com/egao1980/crypto-protocol). The Ironclad backend implements **both** protocols in one system — there is no separate `secrets-backend-os`.

```lisp
(asdf:load-system "crypto-backend-ironclad")
;; binds *secrets-backend* and *crypto-backend*

(stack-secrets:token-hex 32)
(stack-secrets:token-urlsafe 32)
(stack-secrets:uuid :version :v4)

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
