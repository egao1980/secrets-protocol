(defsystem "secrets-protocol"
  :version "0.6.0"
  :description "CLOS secrets protocol for cl-stack (CSPRNG, tokens, compare, UUID, password KDF)"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("encoding-protocol" (:version "datetime-protocol" "0.8.0")
               (:version "atomic-protocol" "0.1.2")
               (:feature (:or :windows :win32 :mswindows) "cffi"))
  :properties (:cl-repo
               (:ci (:with ("secrets-protocol/store" "secrets-protocol/otp" "secrets-protocol/os-store"))))
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "conditions")
               (:file "protocol")
               (:file "os-random"))
  :in-order-to ((test-op (test-op "secrets-protocol/tests"))))

(defsystem "secrets-protocol/store"
  :version "0.2.0"
  :description "Secret refs + store protocol for secrets-protocol (no material on refs)"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("secrets-protocol")
  :serial t
  :pathname "src/store"
  :components ((:file "store"))
  :in-order-to ((test-op (test-op "secrets-protocol/tests"))))

(defsystem "secrets-protocol/os-store"
  :version "0.1.0"
  :description "The OS secret store for secrets-protocol: macOS Keychain, Windows Credential Manager, libsecret"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("secrets-protocol/store" "encoding-protocol" "cffi")
  :serial t
  :pathname "src/os-store"
  :components ((:file "common")
               (:file "macos" :if-feature :darwin)
               (:file "windows" :if-feature (:or :windows :win32 :mswindows))
               (:file "libsecret"
                :if-feature (:not (:or :darwin :windows :win32 :mswindows))))
  :in-order-to ((test-op (test-op "secrets-protocol/tests"))))

(defsystem "secrets-protocol/otp"
  :version "0.1.0"
  :description "One-time passwords for secrets-protocol: HOTP (RFC 4226), TOTP (RFC 6238), otpauth URIs"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("secrets-protocol" "encoding-protocol"
               (:version "crypto-protocol" "0.11.0")
               (:version "datetime-protocol" "0.8.0")
               (:version "quri" "0.8.0"))
  :serial t
  :pathname "src/otp"
  :components ((:file "otp"))
  :in-order-to ((test-op (test-op "secrets-protocol/tests"))))

(defsystem "secrets-protocol/tests"
  :depends-on ("secrets-protocol" "secrets-protocol/store"
               "secrets-protocol/otp"
               "secrets-protocol/os-store"
               (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "protocol-test")
               (:file "store-test")
               (:file "os-store-test")
               (:file "otp-test")
               (:file "demo-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
