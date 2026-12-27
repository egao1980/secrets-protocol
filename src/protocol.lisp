(in-package #:secrets-protocol)

;;; Python secrets + Java SecureRandom + password KDFs.
;;; Digests/AEAD live in crypto-protocol.

(defclass secrets-backend () ())

(defvar *secrets-backend*)

(defvar *os-secrets-backend*)

(defun %random-backend ()
  (or *secrets-backend* *os-secrets-backend*))

(defun %ensure-backend (backend)
  (or backend (error 'secrets-error :message "No secrets backend selected")))

(defgeneric backend-random-bytes (backend n)
  (:documentation "Return N cryptographically strong random octets."))

(defgeneric backend-uuid (backend &key version)
  (:documentation "Return UUID string. VERSION :v4 (required) or :v7. The default
method builds both from BACKEND-RANDOM-BYTES (MAKE-UUID-V4, MAKE-UUID-V7)."))

(defgeneric backend-password-hash (backend password &key algorithm)
  (:documentation "Return an opaque hash string for PASSWORD (octets) under
ALGORITHM (:argon2id, :argon2i, :pbkdf2 ...; HASH-PASSWORD passes :argon2id by
default). Unsupported ALGORITHM signals SECRETS-ERROR."))

(defgeneric backend-password-verify (backend password hash)
  (:documentation "T if PASSWORD (octets) matches HASH, compared in constant time.
Hashes written by earlier versions and other algorithms the backend knows still
verify. A malformed or out-of-bounds HASH signals SECRETS-ERROR (never a raw Lisp
error), and backends cap the cost parameters they read from HASH."))

(defgeneric backend-password-needs-rehash (backend hash &key algorithm)
  (:documentation "T when HASH was not written with ALGORITHM at the cost
BACKEND-PASSWORD-HASH uses now (an older algorithm or lower parameters): the
caller should hash the password again after a successful verify. NIL when it
matches. A malformed HASH signals SECRETS-ERROR."))

(defmethod backend-password-needs-rehash ((backend secrets-backend) hash &key algorithm)
  (declare (ignore hash algorithm))
  (error 'secrets-error
         :message (format nil "~a does not implement password-needs-rehash"
                          (class-name (class-of backend)))))

(defun random-bytes (n &key (backend (%random-backend)))
  "Return N random octets. A NIL *SECRETS-BACKEND* selects the OS.
An explicit :BACKEND NIL disables generation and signals SECRETS-ERROR."
  (check-type n (integer 0 *))
  (backend-random-bytes (%ensure-backend backend) n))

(defun token-bytes (n &key (backend (%random-backend)))
  "N bytes of CSPRNG output (Python secrets.token_bytes)."
  (random-bytes n :backend backend))

(defun token-hex (n &key (backend (%random-backend)))
  "Hex string of N random bytes (2N chars)."
  (string-downcase
   (encoding-protocol:encode (token-bytes n :backend backend) :encoding :base16)))

(defun %base64url (octets)
  "URL-safe base64 without padding."
  (encoding-protocol:encode octets :encoding :base64url :pad nil))

(defun token-urlsafe (n &key (backend (%random-backend)))
  "URL-safe base64 of N random bytes (Python secrets.token_urlsafe)."
  (%base64url (token-bytes n :backend backend)))

(defun constant-time-equal (a b)
  "Timing-safe equality for octet vectors (Python compare_digest / JCA isEqual)."
  (let ((a (coerce a '(simple-array (unsigned-byte 8) (*))))
        (b (coerce b '(simple-array (unsigned-byte 8) (*)))))
    (let ((res (if (= (length a) (length b)) 0 1)))
      (loop for i from 0 below (min (length a) (length b))
            do (setf res (logior res (logxor (aref a i) (aref b i)))))
      (zerop res))))

(defun uuid (&key (version :v4) (backend (%random-backend)))
  "Return a UUID string using the same backend selection as RANDOM-BYTES."
  (backend-uuid (%ensure-backend backend) :version version))

(defun unix-ms-now ()
  "Unix epoch milliseconds, seconds and fraction from one clock
(DATETIME-PROTOCOL:NOW, so WITH-FIXED-CLOCK applies)."
  (let ((now (datetime-protocol:now)))
    (+ (* (datetime-protocol:instant-seconds now) 1000)
       (floor (datetime-protocol:instant-nanos now) 1000000))))

(defvar *uuid-v7-last-ms* (atomic-protocol:make-atomic-reference :value 0)
  "Highest timestamp MAKE-UUID-V7 has issued (RFC 9562 6.2 monotonic guard).")

(defun %uuid-v7-ms ()
  "UNIX-MS-NOW, never below a timestamp issued before (a clock set back)."
  (let ((now (unix-ms-now)))
    (atomic-protocol:atomic-reference-update *uuid-v7-last-ms*
                                             (lambda (last) (max last now)))))

(defun uuid-string (octets)
  "Canonical RFC 9562 string (8-4-4-4-12 lower-case hex) of 16 UUID OCTETS, as
given (version and variant bits are not touched)."
  (unless (and (typep octets '(vector (unsigned-byte 8))) (= (length octets) 16))
    (error 'secrets-error :message "a UUID is 16 octets"))
  (flet ((hex (start end)
           (with-output-to-string (out)
             (loop for i from start below end
                   do (format out "~(~2,'0x~)" (aref octets i))))))
    (format nil "~a-~a-~a-~a-~a"
            (hex 0 4) (hex 4 6) (hex 6 8) (hex 8 10) (hex 10 16))))

(defun %uuid-string (octets)
  "Old internal name of UUID-STRING, kept for crypto-backend-ironclad <= 0.5.0."
  (uuid-string octets))

(defun %random-octets (given n backend what)
  (let ((octets (if given
                    (coerce given '(simple-array (unsigned-byte 8) (*)))
                    (backend-random-bytes (%ensure-backend backend) n))))
    (unless (= (length octets) n)
      (error 'secrets-error :message (format nil "~a needs ~d random bytes" what n)))
    octets))

(defun make-uuid-v4 (&key random-bytes (backend (%random-backend)))
  "RFC 9562 UUID version 4 string. RANDOM-BYTES is 16 CSPRNG octets (or drawn
from BACKEND); the version and variant bits are set over them."
  (let ((octets (copy-seq (%random-octets random-bytes 16 backend "UUID v4"))))
    (setf (aref octets 6) (logior (logand (aref octets 6) #x0f) #x40)
          (aref octets 8) (logior (logand (aref octets 8) #x3f) #x80))
    (uuid-string octets)))

(defun make-uuid-v7 (&key unix-ms random-bytes (backend (%random-backend)))
  "RFC 9562 UUID version 7 string.
   RANDOM-BYTES is 10 CSPRNG octets (or drawn from BACKEND).
   UNIX-MS defaults to the current time from one clock, never below a timestamp
   issued before in this image (RFC 9562 6.2); a given UNIX-MS is used as is."
  (let* ((ms (or unix-ms (%uuid-v7-ms)))
         (rand (%random-octets random-bytes 10 backend "UUID v7"))
         (octets (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)))
    (setf (aref octets 0) (ldb (byte 8 40) ms)
          (aref octets 1) (ldb (byte 8 32) ms)
          (aref octets 2) (ldb (byte 8 24) ms)
          (aref octets 3) (ldb (byte 8 16) ms)
          (aref octets 4) (ldb (byte 8 8) ms)
          (aref octets 5) (ldb (byte 8 0) ms))
    (replace octets rand :start1 6)
    (setf (aref octets 6) (logior (logand (aref octets 6) #x0f) #x70)
          (aref octets 8) (logior (logand (aref octets 8) #x3f) #x80))
    (uuid-string octets)))

(defmethod backend-uuid ((backend secrets-backend) &key (version :v4))
  (ecase version
    ((:v4 :4) (make-uuid-v4 :backend backend))
    ((:v7 :7) (make-uuid-v7 :backend backend))))

(defun %password-octets (password)
  (etypecase password
    ((simple-array (unsigned-byte 8) (*)) password)
    ((vector (unsigned-byte 8)) (coerce password '(simple-array (unsigned-byte 8) (*))))
    (string
     (coerce (encoding-protocol:encode password :encoding :utf-8)
             '(simple-array (unsigned-byte 8) (*))))))

(defun hash-password (password &key (algorithm :argon2id) (backend *secrets-backend*))
  "Hash PASSWORD (a string, UTF-8, or octets) for storage. ALGORITHM :argon2id by
default (RFC 9106); :argon2i and :pbkdf2 when the backend has them."
  (backend-password-hash (%ensure-backend backend) (%password-octets password)
                         :algorithm algorithm))

(defun verify-password (password hash &key (backend *secrets-backend*))
  "T if PASSWORD matches HASH (from HASH-PASSWORD, any algorithm or version the
backend reads), NIL if it does not: check the value. A malformed HASH signals
SECRETS-ERROR. After T, check PASSWORD-NEEDS-REHASH and store a fresh hash if T."
  (backend-password-verify (%ensure-backend backend) (%password-octets password) hash))

(defun password-needs-rehash (hash &key (algorithm :argon2id) (backend *secrets-backend*))
  "T when HASH is weaker than what HASH-PASSWORD writes now with ALGORITHM (another
algorithm, or lower cost parameters): after a successful VERIFY-PASSWORD, hash the
password again and store the new hash. NIL when HASH is current."
  (backend-password-needs-rehash (%ensure-backend backend) hash :algorithm algorithm))
