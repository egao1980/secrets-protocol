(in-package #:secrets-protocol)

;;; The secret store of the operating system: Keychain on macOS, Credential
;;; Manager on Windows, the Secret Service (GNOME Keyring, KWallet) through
;;; libsecret elsewhere. NAME is the service, KEY the account. The methods are
;;; in macos.lisp, windows.lisp and libsecret.lisp, one of which is loaded.

(defclass os-secret-store (secret-store)
  ((prompt :initarg :prompt :reader os-secret-store-prompt)))

(defun make-os-secret-store (&key (prompt t))
  "The current user's secret store in the operating system. It may ask the user
to unlock it or to allow the access. With PROMPT NIL it never does: the call
signals SECRET-STORE-UNAVAILABLE, for servers and tests."
  (make-instance 'os-secret-store :prompt prompt))

(defun %check-entry (name key)
  (check-type name string)
  (check-type key string)
  (when (or (string= name "") (string= key ""))
    (error 'secrets-error :message "the name and the key of a secret cannot be empty")))

(defmacro %with-foreign-octets ((pointer length octets) &body body)
  "POINTER to a foreign copy of OCTETS, cleared afterwards, and its LENGTH."
  (let ((source (gensym "OCTETS")) (i (gensym "I")))
    `(let* ((,source ,octets) (,length (length ,source)))
       (cffi:with-foreign-object (,pointer :uint8 (max 1 ,length))
         (unwind-protect
              (progn
                (dotimes (,i ,length)
                  (setf (cffi:mem-aref ,pointer :uint8 ,i) (aref ,source ,i)))
                ,@body)
           (dotimes (,i ,length)
             (setf (cffi:mem-aref ,pointer :uint8 ,i) 0)))))))

(defun %foreign-material (pointer length)
  "The string whose UTF-8 octets are at POINTER."
  (let ((octets (make-array length :element-type '(unsigned-byte 8))))
    (dotimes (i length)
      (setf (aref octets i) (cffi:mem-aref pointer :uint8 i)))
    (handler-case (encoding-protocol:decode octets :encoding :utf-8 :strict t)
      (encoding-protocol:encoding-error ()
        ;; no :CAUSE, it could quote the secret
        (error 'secrets-error :message "the stored secret is not UTF-8 text")))))
