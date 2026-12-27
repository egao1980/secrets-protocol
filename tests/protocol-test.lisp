(in-package #:secrets-protocol/tests)

;;; Protocol-only. Ironclad backend lives in crypto-backend-ironclad.

(deftest nil-binding-uses-os-randomness
  (let ((secrets-protocol:*secrets-backend* nil))
    (ok (typep (secrets-protocol:random-bytes 8) '(vector (unsigned-byte 8) 8)))
    (ok (= 8 (length (secrets-protocol:token-bytes 8))))
    (ok (= 16 (length (secrets-protocol:token-hex 8))))
    (ok (= 4 (length (secrets-protocol:token-urlsafe 3))))
    (ok (= 36 (length (secrets-protocol:uuid))))
    (ok (= 36 (length (secrets-protocol:make-uuid-v4))))
    (ok (= 36 (length (secrets-protocol:make-uuid-v7))))
    (ok (signals (secrets-protocol:hash-password "test")
                 'secrets-protocol:secrets-error))))

(deftest explicit-nil-disables-randomness
  (let ((secrets-protocol:*secrets-backend* nil))
    (ok (signals (secrets-protocol:token-hex 8 :backend nil)
                 'secrets-protocol:secrets-error))
    (ok (signals (secrets-protocol:make-uuid-v4 :backend nil)
                 'secrets-protocol:secrets-error))))

(deftest constant-time-equal-pure
  (let ((a (make-array 3 :element-type '(unsigned-byte 8) :initial-contents '(1 2 3)))
        (b (make-array 3 :element-type '(unsigned-byte 8) :initial-contents '(1 2 3)))
        (c (make-array 3 :element-type '(unsigned-byte 8) :initial-contents '(1 2 4))))
    (ok (secrets-protocol:constant-time-equal a b))
    (ng (secrets-protocol:constant-time-equal a c))))

(deftest-parametrize constant-time-equal-strings
    ;; #30: strings compare as their UTF-8 octets
    ((a b expected)
     ("token" "token" t)
     ("token" "tokem" nil)
     ("token" "toke" nil)
     ("toke" "token" nil)
     ("" "" t)
     ("" "a" nil)
     ("pässwörd" "pässwörd" t)
     ("pässwörd" "passwörd" nil)
     ("pä" #(#x70 #xc3 #xa4) t)
     (#(#x70 #xc3 #xa4) "pä" t)
     ("pä" #(#x70 #xe4) nil))
  (ok (eq expected (secrets-protocol:constant-time-equal a b))))

(deftest constant-time-equal-unencodable
  ;; as HASH-PASSWORD: a lone surrogate has no UTF-8 form
  (let ((surrogate (code-char #xD800)))
    (if surrogate
        (ok (signals (secrets-protocol:constant-time-equal (string surrogate) "a")
                     'encoding-protocol:encoding-error))
        (skip "no surrogate characters on this Lisp"))))

(deftest secrets-error-cause
  ;; #31: the underlying condition is kept and shown
  (ok (null (secrets-protocol:secrets-error-cause
             (make-condition 'secrets-protocol:secrets-error :message "m"))))
  (ok (string= "secrets error: m"
               (princ-to-string
                (make-condition 'secrets-protocol:secrets-error :message "m"))))
  (let* ((cause (make-condition 'simple-error :format-control "too many open files"))
         (c (make-condition 'secrets-protocol:secrets-error :message "m" :cause cause)))
    (ok (eq cause (secrets-protocol:secrets-error-cause c)))
    (ok (string= "secrets error: m (too many open files)" (princ-to-string c)))))

(deftest uuid-v7-rfc9562-vector
  ;; RFC 9562 Appendix A.4 (unix_ts_ms / rand_a / rand_b).
  (let* ((rand #(#xCC #xC3 #x18 #xC4 #xDC #x0C #x0C #x07 #x39 #x8F))
         (u (secrets-protocol:make-uuid-v7 :unix-ms #x017F22E279B0
                                           :random-bytes rand)))
    (ok (string= "017f22e2-79b0-7cc3-98c4-dc0c0c07398f" u))
    (ok (char= #\7 (char u 14)))
    (ok (find (char u 19) "89ab"))))

;;; A stub backend: no cryptography. It records what the protocol hands it.

(defclass stub-backend (secrets-protocol:secrets-backend)
  ((last-password :accessor stub-last-password :initform nil)
   (last-algorithm :accessor stub-last-algorithm :initform nil)))

(defmethod secrets-protocol:backend-random-bytes ((b stub-backend) n)
  (make-array n :element-type '(unsigned-byte 8) :initial-element #xAB))

(deftest default-random-bytes
  (let ((first (secrets-protocol:random-bytes 32))
        (second (secrets-protocol:random-bytes 32)))
    (ok (typep first '(vector (unsigned-byte 8) 32)))
    (ok (typep second '(vector (unsigned-byte 8) 32)))
    (ok (not (equalp first second))))
  (ok (typep (secrets-protocol:random-bytes 0) '(vector (unsigned-byte 8) 0))))

(deftest default-tokens
  (ok (= 64 (length (secrets-protocol:token-hex 32))))
  (ok (= 43 (length (secrets-protocol:token-urlsafe 32)))))

(deftest random-backend-selection
  (let ((stub (make-instance 'stub-backend)))
    (ok (string= "abab" (secrets-protocol:token-hex 2 :backend stub)))
    (let ((secrets-protocol:*secrets-backend* stub))
      (ok (equalp #(#xab) (secrets-protocol:random-bytes 1)))
      (ok (signals (secrets-protocol:random-bytes 1 :backend nil)
                   'secrets-protocol:secrets-error)))))

(defmethod secrets-protocol:backend-password-hash ((b stub-backend) password &key algorithm)
  (setf (stub-last-password b) password
        (stub-last-algorithm b) algorithm)
  (format nil "~(~a~)$~{~2,'0x~}" algorithm (coerce password 'list)))

(defmethod secrets-protocol:backend-password-verify ((b stub-backend) password hash)
  (let ((digest (subseq hash (1+ (position #\$ hash)))))
    (string-equal digest (format nil "~{~2,'0x~}" (coerce password 'list)))))

(defmethod secrets-protocol:backend-password-needs-rehash ((b stub-backend) hash &key algorithm)
  (not (string-equal (format nil "~(~a~)$" algorithm) hash
                     :end2 (min (length hash) (1+ (length (string algorithm)))))))

(defun %uuid-ms (uuid)
  "The 48-bit timestamp of a UUID v7 string."
  (parse-integer (remove #\- (subseq uuid 0 13)) :radix 16))

(deftest uuid-v7-time-ordered
  ;; #19: one clock for seconds and milliseconds; never below the last value.
  ;; 100,000 UUIDs and at least two second boundaries.
  (let* ((rand (make-array 10 :element-type '(unsigned-byte 8) :initial-element 0))
         (first-second (floor (%uuid-ms (secrets-protocol:make-uuid-v7 :random-bytes rand)) 1000))
         (count 0)
         (backward 0)
         (last 0))
    (loop for u = (secrets-protocol:make-uuid-v7 :random-bytes rand)
          for ms = (%uuid-ms u)
          do (incf count)
             (when (< ms last) (incf backward))
             (setf last ms)
          until (and (>= count 100000) (>= (floor ms 1000) (+ first-second 2))))
    (ok (zerop backward) (format nil "~d UUIDs, ~d backward steps" count backward))))

(deftest uuid-v7-clock-going-back
  ;; the RFC 9562 6.2 guard: a clock set back does not move the timestamp back
  (let ((rand (make-array 10 :element-type '(unsigned-byte 8) :initial-element 0))
        (t0 (+ (* 1000 (- (get-universal-time) 2208988800)) 2000)))
    (let ((a (datetime-protocol:with-fixed-clock
                 ((datetime-protocol:make-instant (floor t0 1000) 0))
               (secrets-protocol:make-uuid-v7 :random-bytes rand)))
          (b (datetime-protocol:with-fixed-clock
                 ((datetime-protocol:make-instant (- (floor t0 1000) 5) 0))
               (secrets-protocol:make-uuid-v7 :random-bytes rand))))
      (ok (<= (%uuid-ms a) (%uuid-ms b)))
      (ok (= (floor t0 1000) (floor (%uuid-ms a) 1000))))))

(deftest uuid-v4-and-formatter
  ;; #20: the formatter and v4 are public, for backends
  (ok (string= "00112233-4455-6677-8899-aabbccddeeff"
               (secrets-protocol:uuid-string
                (coerce #(0 #x11 #x22 #x33 #x44 #x55 #x66 #x77 #x88 #x99 #xaa #xbb #xcc #xdd #xee #xff)
                        '(vector (unsigned-byte 8))))))
  (ok (signals (secrets-protocol:uuid-string #(1 2 3)) 'secrets-protocol:secrets-error))
  ;; RFC 9562 A.3
  (let ((u (secrets-protocol:make-uuid-v4
            :random-bytes #(#x91 #x91 #x08 #xf7 #x52 #xd1 #x03 #x20 #x1b #xac
                            #xf8 #x47 #xdb #x41 #x48 #xa8))))
    (ok (string= "919108f7-52d1-4320-9bac-f847db4148a8" u)))
  (ok (signals (secrets-protocol:make-uuid-v4 :random-bytes #(1 2)) 'secrets-protocol:secrets-error))
  (let ((secrets-protocol:*secrets-backend* (make-instance 'stub-backend)))
    (ok (string= "abababab-abab-4bab-abab-abababababab" (secrets-protocol:uuid)))
    (ok (char= #\7 (char (secrets-protocol:uuid :version :v7) 14)))))

(deftest hash-password-utf8-and-default
  ;; #20: UTF-8 through encoding-protocol (no babel); #22: Argon2id by default
  (let ((b (make-instance 'stub-backend)))
    (let ((h (secrets-protocol:hash-password "päss" :backend b)))
      (ok (equalp #(#x70 #xc3 #xa4 #x73 #x73) (stub-last-password b)))
      (ok (eq :argon2id (stub-last-algorithm b)))
      (ok (eql 0 (search "argon2id$" h)))
      (ok (secrets-protocol:verify-password "päss" h :backend b))
      (ng (secrets-protocol:verify-password "pass" h :backend b)))
    (secrets-protocol:hash-password "x" :algorithm :pbkdf2 :backend b)
    (ok (eq :pbkdf2 (stub-last-algorithm b)))
    ;; a hash written with the old default still verifies
    (ok (secrets-protocol:verify-password "x" "argon2i$78" :backend b))))

(deftest password-needs-rehash
  (let ((b (make-instance 'stub-backend)))
    (ok (secrets-protocol:password-needs-rehash "argon2i$78" :backend b))
    (ng (secrets-protocol:password-needs-rehash
         (secrets-protocol:hash-password "x" :backend b) :backend b))
    (ng (secrets-protocol:password-needs-rehash "pbkdf2$78" :algorithm :pbkdf2 :backend b)))
  (let ((secrets-protocol:*secrets-backend* nil))
    (ok (signals (secrets-protocol:password-needs-rehash "argon2i$78")
                 'secrets-protocol:secrets-error)))
  ;; a backend without the method: an error, never a silent NIL
  (ok (signals (secrets-protocol:password-needs-rehash
                "argon2i$78" :backend (make-instance 'secrets-protocol:secrets-backend))
               'secrets-protocol:secrets-error)))
