(in-package #:secrets-protocol)

;;; Secret refs name material; they never hold it. Resolve via a store.

(defclass secret-ref ()
  ((name :initarg :name :reader secret-ref-name)
   (key :initarg :key :reader secret-ref-key)
   (inject :initarg :inject :reader secret-ref-inject :initform :env))
  (:documentation
   "Handle for a named secret. NAME+KEY identify the entry; INJECT is
:env or :file. Material is never stored on the ref."))

(defun secret-ref-p (object)
  (typep object 'secret-ref))

(defun make-secret-ref (&key name key (inject :env))
  (check-type name string)
  (check-type key string)
  (unless (member inject '(:env :file))
    (error 'secrets-error
           :message (format nil "inject must be :env or :file, got ~s" inject)))
  (make-instance 'secret-ref :name name :key key :inject inject))

(defun %secret-refs (name keys)
  (loop for key in (sort keys #'string<)
        collect (make-secret-ref :name name :key key)))

(defclass secret-store () ()
  (:documentation "Protocol class. A store has methods on FIND-SECRET, PUT-SECRET,
DELETE-SECRET and LIST-SECRETS; RESOLVE-SECRET works on top of FIND-SECRET."))

(defun secret-store-p (object)
  (typep object 'secret-store))

(defgeneric resolve-secret (store ref)
  (:documentation
   "Return string material for REF from STORE.
Signals SECRETS-ERROR when missing; restart USE-VALUE supplies a value."))

(defgeneric put-secret (store name key material)
  (:documentation "Store string MATERIAL under NAME+KEY, in place of what was there.
Returns MATERIAL."))

(defgeneric find-secret (store name key)
  (:documentation "The string stored under NAME+KEY, or NIL."))

(defgeneric delete-secret (store name key)
  (:documentation "Remove what is stored under NAME+KEY. T if there was something."))

(defgeneric list-secrets (store name)
  (:documentation "A SECRET-REF for each key stored under NAME, sorted by key. The
material is not read."))

(defmethod resolve-secret ((store secret-store) (ref secret-ref))
  (let ((name (secret-ref-name ref))
        (key (secret-ref-key ref)))
    (or (find-secret store name key)
        (restart-case
            (error 'secrets-error
                   :message (format nil "secret ~s / ~s not found" name key))
          (use-value (value)
            :report "Use a supplied secret value instead"
            :interactive (lambda ()
                           (format *query-io* "Secret value: ")
                           (force-output *query-io*)
                           (list (read-line *query-io*)))
            value)))))

(defclass in-memory-secret-store (secret-store)
  ((table :initarg :table :accessor in-memory-secret-store-table
          :initform (make-hash-table :test 'equal)))
  (:documentation "Hash-table store for tests. Keys are (NAME . KEY)."))

(defun in-memory-secret-store-p (object)
  (typep object 'in-memory-secret-store))

(defun make-in-memory-secret-store (&key secrets)
  "SECRETS is a list of (NAME KEY MATERIAL) triples."
  (let ((store (make-instance 'in-memory-secret-store)))
    (dolist (entry secrets store)
      (destructuring-bind (name key material) entry
        (put-secret store name key material)))))

(defmethod put-secret ((store in-memory-secret-store) name key material)
  (check-type name string)
  (check-type key string)
  (check-type material string)
  (setf (gethash (cons name key) (in-memory-secret-store-table store)) material)
  material)

(defmethod find-secret ((store in-memory-secret-store) name key)
  (values (gethash (cons name key) (in-memory-secret-store-table store))))

(defmethod delete-secret ((store in-memory-secret-store) name key)
  (remhash (cons name key) (in-memory-secret-store-table store)))

(defmethod list-secrets ((store in-memory-secret-store) name)
  (%secret-refs name (loop for (entry-name . key)
                             being the hash-keys of (in-memory-secret-store-table store)
                           when (equal name entry-name) collect key)))
