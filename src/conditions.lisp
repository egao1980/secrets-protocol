(in-package #:secrets-protocol)

(define-condition secrets-error (error)
  ((message :initarg :message :reader secrets-error-message :initform nil)
   (cause :initarg :cause :reader secrets-error-cause :initform nil
          :documentation "The condition that led to this one, or NIL."))
  (:report (lambda (c s)
             (format s "secrets error~@[: ~a~]~@[ (~a)~]"
                     (secrets-error-message c) (secrets-error-cause c)))))

(define-condition secret-store-unavailable (secrets-error) ()
  (:documentation "The secret store cannot be used now: locked, not running, not
installed, or it needs the user and may not ask."))
