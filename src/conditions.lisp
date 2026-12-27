(in-package #:secrets-protocol)

(define-condition secrets-error (error)
  ((message :initarg :message :reader secrets-error-message :initform nil)
   (cause :initarg :cause :reader secrets-error-cause :initform nil
          :documentation "The condition that led to this one, or NIL."))
  (:report (lambda (c s)
             (format s "secrets error~@[: ~a~]~@[ (~a)~]"
                     (secrets-error-message c) (secrets-error-cause c)))))

(define-condition secrets-verify-error (secrets-error) ())
