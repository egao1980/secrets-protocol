(in-package #:secrets-protocol)

;;; Generic credentials of Credential Manager: target NAME/KEY, user name KEY, as
;;; keytar writes them. They stay on this machine.

(cffi:load-foreign-library "advapi32.dll")

(cffi:defcstruct %credential
  (flags :uint32)
  (type :uint32)
  (target-name :pointer)
  (comment :pointer)
  (last-written :uint32 :count 2)
  (blob-size :uint32)
  (blob :pointer)
  (persist :uint32)
  (attribute-count :uint32)
  (attributes :pointer)
  (target-alias :pointer)
  (user-name :pointer))

(defconstant +generic+ 1)
(defconstant +persist-local-machine+ 2)
(defconstant +max-blob-size+ 2560)
(defconstant +error-not-found+ 1168)
(defconstant +error-no-such-logon-session+ 1312)

(defmacro %credential-slot (pointer slot)
  `(cffi:foreign-slot-value ,pointer '(:struct %credential) ',slot))

(defun %wide-string (pointer)
  (if (cffi:null-pointer-p pointer)
      ""
      (values (cffi:foreign-string-to-lisp pointer :encoding :utf-16le))))

(defun %credential-target (name key)
  "NAME/KEY. A / in NAME is escaped, so that two entries never share a target; so
is *, which CredEnumerate takes for a wildcard."
  (with-output-to-string (target)
    (loop for char across name
          do (case char
               (#\% (write-string "%25" target))
               (#\/ (write-string "%2F" target))
               (#\* (write-string "%2A" target))
               (t (write-char char target))))
    (write-char #\/ target)
    (write-string key target)))

(defun %check-credential-call (result)
  "T for success, NIL when there is no such credential; anything else is an error."
  (or (/= 0 result)
      (let ((code (cffi:foreign-funcall "GetLastError" :uint32)))
        (unless (= code +error-not-found+)
          (error (if (= code +error-no-such-logon-session+)
                     'secret-store-unavailable
                     'secrets-error)
                 :message (format nil "Credential Manager: error ~d" code))))))

(defun %call-with-credential (target function)
  "The value of FUNCTION on the credential stored for TARGET, or NIL."
  (cffi:with-foreign-object (result :pointer)
    (cffi:with-foreign-string (wide target :encoding :utf-16le)
      (when (%check-credential-call
             (cffi:foreign-funcall "CredReadW" :pointer wide :uint32 +generic+
                                               :uint32 0 :pointer result :int))
        (let ((credential (cffi:mem-ref result :pointer)))
          (unwind-protect (funcall function credential)
            (cffi:foreign-funcall "CredFree" :pointer credential :void)))))))

(defun %credential-is-p (credential target)
  "Windows ignores case when it looks TARGET up."
  (string= target (%wide-string (%credential-slot credential target-name))))

(defmethod find-secret ((store os-secret-store) name key)
  (%check-entry name key)
  (let ((target (%credential-target name key)))
    (%call-with-credential
     target
     (lambda (credential)
       (when (%credential-is-p credential target)
         (%foreign-material (%credential-slot credential blob)
                            (%credential-slot credential blob-size)))))))

(defmethod put-secret ((store os-secret-store) name key material)
  (%check-entry name key)
  (check-type material string)
  (let ((target (%credential-target name key))
        (octets (%octets material)))
    (when (> (length octets) +max-blob-size+)
      (error 'secrets-error
             :message (format nil "Credential Manager holds at most ~d octets, got ~d"
                              +max-blob-size+ (length octets))))
    (%call-with-credential
     target
     (lambda (credential)
       (unless (%credential-is-p credential target)
         (error 'secrets-error
                :message "Credential Manager has an entry that differs only in case"))))
    (cffi:with-foreign-strings ((wide-target target :encoding :utf-16le)
                                (wide-key key :encoding :utf-16le))
      (%with-foreign-octets (pointer length octets)
        (cffi:with-foreign-object (credential '(:struct %credential))
          (dotimes (i (cffi:foreign-type-size '(:struct %credential)))
            (setf (cffi:mem-aref credential :uint8 i) 0))
          (setf (%credential-slot credential type) +generic+
                (%credential-slot credential target-name) wide-target
                (%credential-slot credential blob-size) length
                (%credential-slot credential blob) pointer
                (%credential-slot credential persist) +persist-local-machine+
                (%credential-slot credential user-name) wide-key)
          (%check-credential-call
           (cffi:foreign-funcall "CredWriteW" :pointer credential :uint32 0 :int))))))
  material)

(defmethod delete-secret ((store os-secret-store) name key)
  (%check-entry name key)
  (let ((target (%credential-target name key)))
    (when (%call-with-credential
           target (lambda (credential) (%credential-is-p credential target)))
      (cffi:with-foreign-string (wide target :encoding :utf-16le)
        (%check-credential-call
         (cffi:foreign-funcall "CredDeleteW" :pointer wide :uint32 +generic+
                                             :uint32 0 :int))))))

(defmethod list-secrets ((store os-secret-store) name)
  (check-type name string)
  (cffi:with-foreign-objects ((count :uint32) (result :pointer))
    (cffi:with-foreign-string (filter (%credential-target name "*") :encoding :utf-16le)
      (when (%check-credential-call
             (cffi:foreign-funcall "CredEnumerateW" :pointer filter :uint32 0
                                                    :pointer count :pointer result :int))
        (let ((credentials (cffi:mem-ref result :pointer)))
          (unwind-protect
               (%secret-refs
                name
                (loop for i below (cffi:mem-ref count :uint32)
                      for credential = (cffi:mem-aref credentials :pointer i)
                      for key = (%wide-string (%credential-slot credential user-name))
                      when (and (string/= key "")
                                (%credential-is-p credential (%credential-target name key)))
                        collect key))
            (cffi:foreign-funcall "CredFree" :pointer credentials :void)))))))
