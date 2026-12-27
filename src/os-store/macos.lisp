(in-package #:secrets-protocol)

;;; Generic passwords in the login keychain, through SecItem* of the Security
;;; framework. Every CF object made here is released here.

(cffi:load-foreign-library
 "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
(cffi:load-foreign-library "/System/Library/Frameworks/Security.framework/Security")

(defconstant +cf-utf-8+ #x08000100)

(defun %cf-constant (name)
  "The value of the CFTypeRef variable NAME, such as \"kSecClass\"."
  (cffi:mem-ref (cffi:foreign-symbol-pointer name) :pointer))

(defun %cf-release (object)
  (unless (cffi:null-pointer-p object)
    (cffi:foreign-funcall "CFRelease" :pointer object :void)))

(defmacro %with-cf (bindings &body body)
  "LET* for CF objects this code owns: each is released at the end."
  (if (null bindings)
      `(progn ,@body)
      (destructuring-bind ((variable form) &rest more) bindings
        `(let ((,variable ,form))
           (unwind-protect (%with-cf ,more ,@body)
             (%cf-release ,variable))))))

(defun %cf-string (string)
  (%with-foreign-octets (pointer length (%octets string))
    (cffi:foreign-funcall "CFStringCreateWithBytes"
                          :pointer (cffi:null-pointer) :pointer pointer :long length
                          :uint32 +cf-utf-8+ :uint8 0 :pointer)))

(defun %cf-data (string)
  (%with-foreign-octets (pointer length (%octets string))
    (cffi:foreign-funcall "CFDataCreate" :pointer (cffi:null-pointer)
                                         :pointer pointer :long length :pointer)))

(defun %cf-data-string (data)
  (%foreign-material (cffi:foreign-funcall "CFDataGetBytePtr" :pointer data :pointer)
                     (cffi:foreign-funcall "CFDataGetLength" :pointer data :long)))

(defun %cf-string-string (string)
  (%with-cf ((data (cffi:foreign-funcall "CFStringCreateExternalRepresentation"
                                         :pointer (cffi:null-pointer) :pointer string
                                         :uint32 +cf-utf-8+ :uint8 0 :pointer)))
    (%cf-data-string data)))

(defun %cf-dictionary (&rest names-and-values)
  "A dictionary from names of constants to CF objects, or names of constants."
  (let ((dictionary
          (cffi:foreign-funcall
           "CFDictionaryCreateMutable"
           :pointer (cffi:null-pointer) :long 0
           :pointer (cffi:foreign-symbol-pointer "kCFTypeDictionaryKeyCallBacks")
           :pointer (cffi:foreign-symbol-pointer "kCFTypeDictionaryValueCallBacks")
           :pointer)))
    (loop for (name value) on names-and-values by #'cddr
          do (cffi:foreign-funcall "CFDictionarySetValue"
                                   :pointer dictionary
                                   :pointer (%cf-constant name)
                                   :pointer (if (stringp value) (%cf-constant value) value)
                                   :void))
    dictionary))

(defconstant +item-not-found+ -25300)

(defparameter *keychain-unavailable*
  '(-25291                              ; not available
    -25293                              ; authorization failed
    -25294 -25307                       ; no such keychain, no default keychain
    -25308                              ; interaction not allowed
    -128)                               ; the user cancelled
  "OSStatus values that mean the keychain, not the request, is the problem.")

(defun %check-status (status)
  "T for success, NIL when there is no such item; anything else is an error."
  (cond
    ((zerop status) t)
    ((= status +item-not-found+) nil)
    (t
     (let ((text (%with-cf ((string (cffi:foreign-funcall
                                     "SecCopyErrorMessageString"
                                     :int32 status :pointer (cffi:null-pointer) :pointer)))
                   (if (cffi:null-pointer-p string)
                       "unknown error"
                       (%cf-string-string string)))))
       (error (if (member status *keychain-unavailable*)
                  'secret-store-unavailable
                  'secrets-error)
              :message (format nil "Keychain: ~a (~d)" text status))))))

(defun %call-with-prompting (store function)
  "Call FUNCTION; without PROMPT the process may not open keychain dialogs
meanwhile. The switch is one per process."
  (if (os-secret-store-prompt store)
      (funcall function)
      (cffi:with-foreign-object (allowed :uint8)
        (setf (cffi:mem-ref allowed :uint8) 1)
        (cffi:foreign-funcall "SecKeychainGetUserInteractionAllowed"
                              :pointer allowed :int32)
        (flet ((allow (value)
                 (cffi:foreign-funcall "SecKeychainSetUserInteractionAllowed"
                                       :uint8 value :int32)))
          (allow 0)
          (unwind-protect (funcall function)
            (allow (cffi:mem-ref allowed :uint8)))))))

(defmacro %with-prompting ((store) &body body)
  `(%call-with-prompting ,store (lambda () ,@body)))

(defun %copy-matching (query function)
  "The value of FUNCTION on what SecItemCopyMatching finds, or NIL."
  (cffi:with-foreign-object (result :pointer)
    (setf (cffi:mem-ref result :pointer) (cffi:null-pointer))
    (when (%check-status (cffi:foreign-funcall "SecItemCopyMatching"
                                               :pointer query :pointer result :int32))
      (%with-cf ((found (cffi:mem-ref result :pointer)))
        (funcall function found)))))

(defmethod find-secret ((store os-secret-store) name key)
  (%check-entry name key)
  (%with-prompting (store)
    (%with-cf ((service (%cf-string name))
               (account (%cf-string key))
               (query (%cf-dictionary "kSecClass" "kSecClassGenericPassword"
                                      "kSecAttrService" service
                                      "kSecAttrAccount" account
                                      "kSecReturnData" "kCFBooleanTrue"
                                      "kSecMatchLimit" "kSecMatchLimitOne")))
      (%copy-matching query #'%cf-data-string))))

(defmethod put-secret ((store os-secret-store) name key material)
  (%check-entry name key)
  (check-type material string)
  (%with-prompting (store)
    (%with-cf ((service (%cf-string name))
               (account (%cf-string key))
               (data (%cf-data material))
               (query (%cf-dictionary "kSecClass" "kSecClassGenericPassword"
                                      "kSecAttrService" service
                                      "kSecAttrAccount" account))
               (change (%cf-dictionary "kSecValueData" data))
               (item (%cf-dictionary "kSecClass" "kSecClassGenericPassword"
                                     "kSecAttrService" service
                                     "kSecAttrAccount" account
                                     "kSecValueData" data)))
      (unless (%check-status (cffi:foreign-funcall "SecItemUpdate" :pointer query
                                                                   :pointer change :int32))
        (%check-status (cffi:foreign-funcall "SecItemAdd" :pointer item
                                                          :pointer (cffi:null-pointer)
                                                          :int32)))))
  material)

(defmethod delete-secret ((store os-secret-store) name key)
  (%check-entry name key)
  (%with-prompting (store)
    (%with-cf ((service (%cf-string name))
               (account (%cf-string key))
               (query (%cf-dictionary "kSecClass" "kSecClassGenericPassword"
                                      "kSecAttrService" service
                                      "kSecAttrAccount" account)))
      (%check-status (cffi:foreign-funcall "SecItemDelete" :pointer query :int32)))))

(defmethod list-secrets ((store os-secret-store) name)
  (check-type name string)
  (flet ((accounts (items)
           (loop for i below (cffi:foreign-funcall "CFArrayGetCount" :pointer items :long)
                 for item = (cffi:foreign-funcall "CFArrayGetValueAtIndex"
                                                  :pointer items :long i :pointer)
                 for account = (cffi:foreign-funcall
                                "CFDictionaryGetValue"
                                :pointer item :pointer (%cf-constant "kSecAttrAccount")
                                :pointer)
                 unless (cffi:null-pointer-p account)
                   collect (%cf-string-string account))))
    (%with-prompting (store)
      (%with-cf ((service (%cf-string name))
                 (query (%cf-dictionary "kSecClass" "kSecClassGenericPassword"
                                        "kSecAttrService" service
                                        "kSecReturnAttributes" "kCFBooleanTrue"
                                        "kSecMatchLimit" "kSecMatchLimitAll")))
        (%secret-refs name (%copy-matching query #'accounts))))))
