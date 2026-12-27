(in-package #:secrets-protocol)

(defclass os-secrets-backend (secrets-backend) ())

#-(or windows win32 mswindows)
(defun %fill-os-random (octets)
  (handler-case
      (with-open-file (source #p"/dev/urandom" :element-type '(unsigned-byte 8))
        (unless (= (length octets) (read-sequence octets source))
          (error 'secrets-error :message "Short read from /dev/urandom")))
    ((or file-error stream-error) (c)
      (error 'secrets-error :message "Cannot read /dev/urandom" :cause c))))

#+(or windows win32 mswindows)
(defparameter *bcrypt*
  ;; Load the system DLL by absolute path, independent of the working directory.
  (cffi:with-foreign-object (buffer :uint16 260)
    (let ((length (cffi:foreign-funcall ("GetSystemDirectoryW" :convention :stdcall)
                    :pointer buffer :uint 260 :uint)))
      (when (< 0 length 260)
        (handler-case
            (cffi:load-foreign-library
             (concatenate 'string
                          (cffi:foreign-string-to-lisp buffer :count (* 2 length)
                                                       :encoding :utf-16le)
                          "\\bcrypt.dll"))
          (cffi:load-foreign-library-error () nil))))))

#+(or windows win32 mswindows)
(defun %fill-os-random (octets)
  (let ((generate (and *bcrypt*
                       (cffi:foreign-symbol-pointer "BCryptGenRandom" :library *bcrypt*))))
    (unless generate
      (error 'secrets-error :message "BCryptGenRandom unavailable"))
    (cffi:with-pointer-to-vector-data (ptr octets)
      ;; Keep each length within ULONG. Flag 2 is BCRYPT_USE_SYSTEM_PREFERRED_RNG.
      (loop for start from 0 below (length octets) by 65536
            for count = (min 65536 (- (length octets) start))
            unless (zerop (cffi:foreign-funcall-pointer generate (:convention :stdcall)
                            :pointer (cffi:null-pointer) :pointer (cffi:inc-pointer ptr start)
                            :uint32 count :uint32 2 :int32))
              do (error 'secrets-error :message "BCryptGenRandom failed")))))

(defmethod backend-random-bytes ((backend os-secrets-backend) n)
  (let ((octets (make-array n :element-type '(unsigned-byte 8))))
    (when (plusp n)
      (%fill-os-random octets))
    octets))

(defmethod backend-password-hash ((backend os-secrets-backend) password &key algorithm)
  (declare (ignore password algorithm))
  (error 'secrets-error :message "OS backend cannot hash passwords"))

(defmethod backend-password-verify ((backend os-secrets-backend) password hash)
  (declare (ignore password hash))
  (error 'secrets-error :message "OS backend cannot verify passwords"))

(defvar *os-secrets-backend* (make-instance 'os-secrets-backend))

(defvar *secrets-backend* *os-secrets-backend*)
