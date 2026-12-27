(in-package #:secrets-protocol/tests)

;;; What every store does (#17), checked on the in-memory one and on the one of
;;; the operating system. The latter runs only where there is an unlocked one: not
;;; in a container. With SECRETS_OS_STORE=required its absence is a failure.

(defparameter *entry* "secrets-protocol-test")

(defun entry-name ()
  "A name of its own for each test run: other processes share the OS store."
  (format nil "~a-~a" *entry* (secrets-protocol:token-hex 8)))

(defun call-with-os-store (function)
  "Call FUNCTION with the OS store and a fresh name, whose entries are removed
afterwards. Skips when the store is not available."
  (let ((store (secrets-protocol:make-os-secret-store :prompt nil))
        (name (entry-name)))
    (handler-case (secrets-protocol:put-secret store name "probe" "x")
      (secrets-protocol:secret-store-unavailable (condition)
        (if (equal "required" (uiop:getenv "SECRETS_OS_STORE"))
            (fail (princ-to-string condition))
            (skip (princ-to-string condition)))
        (return-from call-with-os-store)))
    (unwind-protect
         (progn (secrets-protocol:delete-secret store name "probe")
                (funcall function store name))
      (dolist (ref (secrets-protocol:list-secrets store name))
        (secrets-protocol:delete-secret store name (secrets-protocol:secret-ref-key ref))))))

(defun check-store (store name)
  (flet ((keys ()
           (mapcar #'secrets-protocol:secret-ref-key
                   (secrets-protocol:list-secrets store name))))
    (testing "nothing there"
      (ok (null (secrets-protocol:find-secret store name "al")))
      (ok (null (secrets-protocol:list-secrets store name)))
      (ng (secrets-protocol:delete-secret store name "al"))
      (ok (signals (secrets-protocol:resolve-secret
                    store (secrets-protocol:make-secret-ref :name name :key "al"))
                   'secrets-protocol:secrets-error)))
    (testing "put, find, resolve"
      (ok (equal "s3cret" (secrets-protocol:put-secret store name "al" "s3cret")))
      (ok (equal "s3cret" (secrets-protocol:find-secret store name "al")))
      (ok (equal "s3cret" (secrets-protocol:resolve-secret
                           store (secrets-protocol:make-secret-ref :name name :key "al")))))
    (testing "put again replaces"
      (secrets-protocol:put-secret store name "al" "changed")
      (ok (equal "changed" (secrets-protocol:find-secret store name "al")))
      (ok (equal '("al") (keys))))
    (testing "text that is not ASCII, in material and key; spaces, newline, empty"
      (let ((text (format nil "päss ж ~%end")))
        (secrets-protocol:put-secret store name "üser@example.com" text)
        (ok (equal text (secrets-protocol:find-secret store name "üser@example.com"))))
      (secrets-protocol:put-secret store name "empty" "")
      (ok (equal "" (secrets-protocol:find-secret store name "empty"))))
    (testing "list: references sorted by key, only of this name"
      (secrets-protocol:put-secret store (format nil "~a/x" name) "other" "y")
      (unwind-protect
           (progn
             (ok (equal '("al" "empty" "üser@example.com") (keys)))
             (ok (every #'secrets-protocol:secret-ref-p
                        (secrets-protocol:list-secrets store name)))
             (ok (null (secrets-protocol:find-secret store name "x/other"))))
        (ok (secrets-protocol:delete-secret store (format nil "~a/x" name) "other"))))
    (testing "delete"
      (ok (secrets-protocol:delete-secret store name "al"))
      (ok (null (secrets-protocol:find-secret store name "al")))
      (ng (secrets-protocol:delete-secret store name "al"))
      (ok (equal '("empty" "üser@example.com") (keys))))))

(deftest in-memory-store-conforms
  (check-store (secrets-protocol:make-in-memory-secret-store) "svc"))

(deftest os-store-conforms
  (call-with-os-store #'check-store))

(deftest os-store-keys-that-differ-in-case
  ;; Credential Manager takes them for the same entry: an error, never a silent
  ;; overwrite or the other key's secret
  (call-with-os-store
   (lambda (store name)
     (secrets-protocol:put-secret store name "key" "lower")
     (ok (null (secrets-protocol:find-secret store name "KEY")))
     (handler-case (secrets-protocol:put-secret store name "KEY" "upper")
       (secrets-protocol:secrets-error (condition)
         (ok (search "case" (princ-to-string condition)))))
     (ok (equal "lower" (secrets-protocol:find-secret store name "key"))))))

(deftest os-store-refuses-empty-names
  (let ((store (secrets-protocol:make-os-secret-store :prompt nil)))
    (ok (signals (secrets-protocol:find-secret store "" "k") 'secrets-protocol:secrets-error))
    (ok (signals (secrets-protocol:put-secret store "n" "" "x")
                 'secrets-protocol:secrets-error))))
