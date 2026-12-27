(defpackage #:secrets-protocol
  (:use #:cl)
  (:nicknames #:stack-secrets)
  (:export #:secrets-error
           #:secrets-error-message
           #:secrets-error-cause
           #:secret-store-unavailable
           #:secrets-backend
           #:*secrets-backend*

           #:backend-random-bytes
           #:backend-uuid
           #:backend-password-hash
           #:backend-password-verify

           #:random-bytes
           #:token-bytes
           #:token-hex
           #:token-urlsafe
           #:constant-time-equal
           #:uuid
           #:make-uuid-v7
           #:hash-password
           #:verify-password

           #:secret-ref
           #:secret-ref-p
           #:make-secret-ref
           #:secret-ref-name
           #:secret-ref-key
           #:secret-ref-inject

           #:secret-store
           #:secret-store-p
           #:resolve-secret
           #:put-secret
           #:find-secret
           #:delete-secret
           #:list-secrets
           #:os-secret-store
           #:make-os-secret-store

           #:in-memory-secret-store
           #:in-memory-secret-store-p
           #:make-in-memory-secret-store
           #:backend-password-needs-rehash
           #:password-needs-rehash
           #:uuid-string
           #:make-uuid-v4
           #:hotp
           #:totp
           #:verify-hotp
           #:verify-totp
           #:make-otp-secret
           #:otpauth-uri
           #:parse-otpauth-uri))

(in-package #:secrets-protocol)
