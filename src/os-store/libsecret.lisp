(in-package #:secrets-protocol)

;;; The Secret Service on the D-Bus session bus, through libsecret 0.19 or
;;; later. Entries carry the attributes service and account, as keytar's do.

(defparameter *libsecret*
  ;; Servers and containers have no libsecret. The system loads there too; a
  ;; call then signals SECRET-STORE-UNAVAILABLE.
  (handler-case
      (progn (cffi:load-foreign-library "libglib-2.0.so.0")
             (cffi:load-foreign-library "libgobject-2.0.so.0")
             (cffi:load-foreign-library "libsecret-1.so.0"))
    (cffi:load-foreign-library-error () nil)))

(cffi:defcstruct %schema-attribute
  (name :pointer)
  (type :int))

(cffi:defcstruct %schema
  (name :pointer)
  (flags :int)
  (attributes (:struct %schema-attribute) :count 32)
  (reserved :pointer :count 8))

(cffi:defcstruct %g-error
  (domain :uint32)
  (code :int)
  (message :pointer))

(cffi:defcstruct %g-list
  (data :pointer)
  (next :pointer)
  (previous :pointer))

(defconstant +search-all+ 2)

(defun %c-string (pointer)
  (values (cffi:foreign-string-to-lisp pointer :encoding :utf-8)))

(defun %g-unref (object)
  (unless (cffi:null-pointer-p object)
    (cffi:foreign-funcall "g_object_unref" :pointer object :void)))

(defun %call-with-g-error (function)
  "The value of FUNCTION, called with a GError**. What libsecret reports there is
a Secret Service that cannot be reached or refuses."
  (cffi:with-foreign-object (place :pointer)
    (setf (cffi:mem-ref place :pointer) (cffi:null-pointer))
    (let ((value (funcall function place))
          (g-error (cffi:mem-ref place :pointer)))
      (unless (cffi:null-pointer-p g-error)
        (let ((text (%c-string (cffi:foreign-slot-value g-error '(:struct %g-error)
                                                        'message))))
          (cffi:foreign-funcall "g_error_free" :pointer g-error :void)
          (error 'secret-store-unavailable
                 :message (format nil "Secret Service: ~a" text))))
      value)))

(defmacro %with-g-error ((place) &body body)
  `(%call-with-g-error (lambda (,place) ,@body)))

(defun %check-unlocked ()
  "Signals SECRET-STORE-UNAVAILABLE when the default collection is missing or
locked: using it would open a dialog."
  (let ((service (%with-g-error (place)
                   (cffi:foreign-funcall "secret_service_get_sync"
                                         :int 0 :pointer (cffi:null-pointer)
                                         :pointer place :pointer)))
        (collection (cffi:null-pointer)))
    (unwind-protect
         (progn
           (setf collection
                 (%with-g-error (place)
                   (cffi:foreign-funcall "secret_collection_for_alias_sync"
                                         :pointer service :string "default" :int 0
                                         :pointer (cffi:null-pointer)
                                         :pointer place :pointer)))
           (when (or (cffi:null-pointer-p collection)
                     (/= 0 (cffi:foreign-funcall "secret_collection_get_locked"
                                                 :pointer collection :int)))
             (error 'secret-store-unavailable
                    :message "Secret Service: the default collection is missing or locked")))
      (%g-unref collection)
      (%g-unref service))))

(defun %call-with-entry (store name key function)
  "Call FUNCTION with a SecretSchema and the GHashTable of the attributes of
NAME and KEY (or NIL for every key)."
  (unless *libsecret*
    (error 'secret-store-unavailable :message "libsecret-1.so.0 cannot be loaded"))
  (unless (os-secret-store-prompt store)
    (%check-unlocked))
  (cffi:with-foreign-strings ((schema-name "org.freedesktop.Secret.Generic")
                              (service "service") (account "account")
                              (name-value name :encoding :utf-8)
                              (key-value (or key "") :encoding :utf-8))
    (cffi:with-foreign-object (schema '(:struct %schema))
      (dotimes (i (cffi:foreign-type-size '(:struct %schema)))
        (setf (cffi:mem-aref schema :uint8 i) 0))
      (setf (cffi:foreign-slot-value schema '(:struct %schema) 'name) schema-name)
      (let ((attributes (cffi:foreign-slot-pointer schema '(:struct %schema) 'attributes))
            (table (cffi:foreign-funcall
                    "g_hash_table_new"
                    :pointer (cffi:foreign-symbol-pointer "g_str_hash")
                    :pointer (cffi:foreign-symbol-pointer "g_str_equal") :pointer)))
        (loop for attribute in (list service account)
              for i from 0
              do (setf (cffi:foreign-slot-value
                        (cffi:mem-aptr attributes '(:struct %schema-attribute) i)
                        '(:struct %schema-attribute) 'name)
                       attribute))
        (unwind-protect
             (flet ((put (attribute value)
                      (cffi:foreign-funcall "g_hash_table_insert" :pointer table
                                            :pointer attribute :pointer value :void)))
               (put service name-value)
               (when key (put account key-value))
               (funcall function schema table))
          (cffi:foreign-funcall "g_hash_table_unref" :pointer table :void))))))

(defmacro %with-entry ((schema table store name &optional key) &body body)
  `(%call-with-entry ,store ,name ,key (lambda (,schema ,table) ,@body)))

(defmethod find-secret ((store os-secret-store) name key)
  (%check-entry name key)
  (%with-entry (schema table store name key)
    (let ((password (%with-g-error (place)
                      (cffi:foreign-funcall "secret_password_lookupv_sync"
                                            :pointer schema :pointer table
                                            :pointer (cffi:null-pointer)
                                            :pointer place :pointer))))
      (unless (cffi:null-pointer-p password)
        (unwind-protect
             (%foreign-material password
                                (loop for i from 0
                                      until (zerop (cffi:mem-aref password :uint8 i))
                                      finally (return i)))
          (cffi:foreign-funcall "secret_password_free" :pointer password :void))))))

(defmethod put-secret ((store os-secret-store) name key material)
  (%check-entry name key)
  (check-type material string)
  (when (find (code-char 0) material)
    (error 'secrets-error :message "libsecret cannot store a NUL character"))
  (%with-entry (schema table store name key)
    (cffi:with-foreign-string (label (format nil "~a/~a" name key) :encoding :utf-8)
      (%with-foreign-octets (password length (concatenate '(vector (unsigned-byte 8))
                                                          (%octets material) '(0)))
        (%with-g-error (place)
          (cffi:foreign-funcall "secret_password_storev_sync"
                                :pointer schema :pointer table :string "default"
                                :pointer label :pointer password
                                :pointer (cffi:null-pointer) :pointer place :int)))))
  material)

(defmethod delete-secret ((store os-secret-store) name key)
  (%check-entry name key)
  (%with-entry (schema table store name key)
    (/= 0 (%with-g-error (place)
            (cffi:foreign-funcall "secret_password_clearv_sync"
                                  :pointer schema :pointer table
                                  :pointer (cffi:null-pointer) :pointer place :int)))))

(defun %item-account (item account)
  "The account attribute (ACCOUNT, a C string) of a SecretRetrievable, or NIL."
  (let ((attributes (cffi:foreign-funcall "secret_retrievable_get_attributes"
                                          :pointer item :pointer)))
    (unwind-protect
         (let ((value (cffi:foreign-funcall "g_hash_table_lookup" :pointer attributes
                                                                  :pointer account :pointer)))
           (unless (cffi:null-pointer-p value)
             (%c-string value)))
      (cffi:foreign-funcall "g_hash_table_unref" :pointer attributes :void))))

(defmethod list-secrets ((store os-secret-store) name)
  (check-type name string)
  (%with-entry (schema table store name)
    (let ((items (%with-g-error (place)
                   (cffi:foreign-funcall "secret_password_searchv_sync"
                                         :pointer schema :pointer table
                                         :int +search-all+ :pointer (cffi:null-pointer)
                                         :pointer place :pointer)))
          (keys '()))
      (cffi:with-foreign-string (account "account")
        (loop for cell = items
                then (cffi:foreign-slot-value cell '(:struct %g-list) 'next)
              until (cffi:null-pointer-p cell)
              do (let* ((item (cffi:foreign-slot-value cell '(:struct %g-list) 'data))
                        (key (%item-account item account)))
                   (when key (push key keys))
                   (%g-unref item))))
      (cffi:foreign-funcall "g_list_free" :pointer items :void)
      (%secret-refs name keys))))
