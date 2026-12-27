(in-package #:secrets-protocol/tests)

;;; One-time passwords (#18): RFC 4226 and RFC 6238 vectors, then the values
;;; pyotp gives (tests/fixtures/otp.sexp, written by tests/pyotp/generate.py).

(defun ascii-octets (string)
  (map '(vector (unsigned-byte 8)) #'char-code string))

(defparameter *rfc-secret* (ascii-octets "12345678901234567890"))
(defparameter *rfc-secret-base32* "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")

(deftest-parametrize hotp-rfc4226-appendix-d
    ((counter code)
     (0 "755224") (1 "287082") (2 "359152") (3 "969429") (4 "338314")
     (5 "254676") (6 "287922") (7 "162583") (8 "399871") (9 "520489"))
  (ok (equal code (secrets-protocol:hotp *rfc-secret* counter)))
  (ok (equal code (secrets-protocol:hotp *rfc-secret-base32* counter))))

(defparameter *rfc6238-seeds*
  ;; the RFC's Java program: the same digits repeated to the HMAC's length
  (loop for (algorithm size) in '((:sha1 20) (:sha256 32) (:sha512 64))
        collect (cons algorithm
                      (ascii-octets
                       (coerce (loop for i below size
                                     collect (char "1234567890" (mod i 10)))
                               'string)))))

(deftest-parametrize totp-rfc6238-appendix-b
    ((time sha1 sha256 sha512)
     (59 "94287082" "46119246" "90693936")
     (1111111109 "07081804" "68084774" "25091201")
     (1111111111 "14050471" "67062674" "99943326")
     (1234567890 "89005924" "91819424" "93441116")
     (2000000000 "69279037" "90698825" "38618901")
     (20000000000 "65353130" "77737706" "47863826"))
  (loop for (algorithm . seed) in *rfc6238-seeds*
        for code in (list sha1 sha256 sha512)
        do (ok (equal code (secrets-protocol:totp seed :time time :digits 8
                                                       :algorithm algorithm)))))

(defparameter *pyotp-rows*
  (with-open-file (in (asdf:system-relative-pathname
                       "secrets-protocol" "tests/fixtures/otp.sexp")
                      :external-format :utf-8)
    (let ((*read-eval* nil))
      (read in))))

(defun pyotp-rows (kind)
  (loop for row in *pyotp-rows*
        when (eq kind (first row)) collect (rest row)))

(deftest hotp-pyotp
  (loop for (algorithm digits secret counter code) in (pyotp-rows :hotp)
        do (ok (equal code (secrets-protocol:hotp secret counter :digits digits
                                                                 :algorithm algorithm)))))

(deftest totp-pyotp
  (loop for (algorithm digits period secret time code) in (pyotp-rows :totp)
        do (ok (equal code (secrets-protocol:totp secret :time time :digits digits
                                                         :period period
                                                         :algorithm algorithm)))))

(deftest otpauth-uri-pyotp
  (loop for (uri secret type account issuer algorithm digits n) in (pyotp-rows :uri)
        for options = (list :type type :account account :issuer issuer
                            :algorithm algorithm :digits digits
                            (if (eq type :hotp) :counter :period) n)
        do (ok (equal uri (apply #'secrets-protocol:otpauth-uri secret options)))
           (multiple-value-bind (octets parsed) (secrets-protocol:parse-otpauth-uri uri)
             (ok (equal options parsed))
             (ok (equal uri (apply #'secrets-protocol:otpauth-uri octets parsed))))))

(deftest totp-uses-the-clock
  (let ((now (datetime-protocol:instant-seconds (datetime-protocol:now)))
        (code (secrets-protocol:totp *rfc-secret*)))
    ;; a period may end between the calls
    (ok (member code (loop for step from -1 to 1
                           collect (secrets-protocol:totp
                                    *rfc-secret* :time (+ now (* 30 step))))
                :test #'equal))
    (ok (secrets-protocol:verify-totp *rfc-secret* code))))

(deftest verify-totp-window
  (flet ((verify (code &rest options)
           (apply #'secrets-protocol:verify-totp *rfc-secret* code :time 300 options))
         (code-at (step)
           (secrets-protocol:hotp *rfc-secret* step)))
    (testing "one step of drift each way by default; the value is the step"
      (ok (eql 10 (verify (code-at 10))))
      (ok (eql 9 (verify (code-at 9))))
      (ok (eql 11 (verify (code-at 11))))
      (ng (verify (code-at 8)))
      (ng (verify (code-at 12))))
    (testing "WINDOW"
      (ng (verify (code-at 9) :window 0))
      (ok (eql 10 (verify (code-at 10) :window 0)))
      (ok (eql 7 (verify (code-at 7) :window 3))))
    (testing "AFTER refuses a step that was used (RFC 6238 5.2)"
      (ng (verify (code-at 10) :after 10))
      (ng (verify (code-at 9) :after 10))
      (ok (eql 11 (verify (code-at 11) :after 10))))
    (testing "no step before the epoch"
      (ok (eql 0 (secrets-protocol:verify-totp *rfc-secret* "755224" :time 0))))
    (testing "digits, algorithm and period reach the comparison"
      (ok (eql 1 (secrets-protocol:verify-totp *rfc-secret* "94287082"
                                               :time 59 :digits 8)))
      (ok (eql 0 (secrets-protocol:verify-totp *rfc-secret* "755224"
                                               :time 59 :period 60)))
      (ok (eql 1 (secrets-protocol:verify-totp
                  (cdr (assoc :sha512 *rfc6238-seeds*)) "90693936"
                  :time 59 :digits 8 :algorithm :sha512))))))

(deftest verify-hotp-look-ahead
  (ok (eql 3 (secrets-protocol:verify-hotp *rfc-secret* "969429" 3)))
  (ng (secrets-protocol:verify-hotp *rfc-secret* "969429" 2))
  (ok (eql 3 (secrets-protocol:verify-hotp *rfc-secret* "969429" 0 :look-ahead 3)))
  (ng (secrets-protocol:verify-hotp *rfc-secret* "969429" 0 :look-ahead 2))
  (testing "a code already used is behind the counter"
    (ng (secrets-protocol:verify-hotp *rfc-secret* "969429" 4 :look-ahead 10))))

(deftest-parametrize verify-malformed-code
    ;; what a person can type: never an error
    ((code)
     ("") ("75522") ("7552244") ("755 224") ("75522a") ("-55224") ("+55224")
     ;; ARABIC-INDIC DIGIT SEVEN
     ((format nil "~a55224" (code-char #x667))))
  (ng (secrets-protocol:verify-hotp *rfc-secret* code 0)))

(deftest-parametrize base32-secret-forms
    ;; as sites show it to type in: groups, lower case, with padding or without
    ((secret)
     ("gezd gnbv gy3t qojq gezd gnbv gy3t qojq")
     ("GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ"))
  (ok (equal "755224" (secrets-protocol:hotp secret 0))))

(deftest base32-secret-padding
  (ok (equal (secrets-protocol:hotp "MZXW6YQ=" 0) (secrets-protocol:hotp "MZXW6YQ" 0)))
  (ok (equal (secrets-protocol:hotp (ascii-octets "foob") 0)
             (secrets-protocol:hotp "MZXW6YQ" 0))))

(deftest-parametrize bad-secret
    ;; a character outside base32, or no octets at all
    ((secret) ("GEZDGNB1") ("GEZDGNB!") ("") (" ") (#()) ("M"))
  (ok (signals (secrets-protocol:hotp secret 0) 'secrets-protocol:secrets-error)))

(deftest-parametrize bad-arguments
    ((arguments)
     ('(-1)) ((list (expt 2 64))) ('(0 :digits 5)) ('(0 :digits 9)) ('(0 :algorithm :md5)))
  (ok (signals (apply #'secrets-protocol:hotp *rfc-secret* arguments) 'type-error)))

(deftest-parametrize make-otp-secret-size
    ;; RFC 4226 R6 / RFC 6238 5.1: as long as the HMAC's output
    ((algorithm octets) (:sha1 20) (:sha256 32) (:sha512 64))
  (let ((secret (secrets-protocol:make-otp-secret :algorithm algorithm)))
    (ok (stringp secret))
    (ng (find #\= secret))
    (ok (= octets (length (encoding-protocol:decode secret :encoding :base32))))
    (ng (equal secret (secrets-protocol:make-otp-secret :algorithm algorithm)))
    (let ((code (secrets-protocol:totp secret :algorithm algorithm)))
      (ok (secrets-protocol:verify-totp secret code :algorithm algorithm)))))

(deftest parse-otpauth-uri-variants
  (flet ((options (uri) (nth-value 1 (secrets-protocol:parse-otpauth-uri uri))))
    (testing "defaults"
      (ok (equal '(:type :totp :account "al" :issuer nil :algorithm :sha1 :digits 6 :period 30)
                 (options "otpauth://totp/al?secret=MZXW6YQ"))))
    (testing "issuer only in the label, encoded colon, space before the account"
      (let ((options (options "otpauth://totp/Big%20Co%3A%20al?secret=MZXW6YQ")))
        (ok (equal "Big Co" (getf options :issuer)))
        (ok (equal "al" (getf options :account)))))
    (testing "the issuer parameter wins over the label"
      (ok (equal "New" (getf (options "otpauth://totp/Old:al?secret=MZXW6YQ&issuer=New")
                             :issuer))))
    (testing "a label that was not percent-encoded"
      (ok (equal "jürgen 100%"
                 (getf (options "otpauth://totp/jürgen 100%?secret=MZXW6YQ") :account))))
    (testing "scheme, type and algorithm in any case; unknown parameters ignored"
      (let ((options (options "OTPAUTH://TOTP/al?secret=mzxw6yq&algorithm=sha256&image=x")))
        (ok (eq :totp (getf options :type)))
        (ok (eq :sha256 (getf options :algorithm)))))
    (testing "the secret comes first, as octets"
      (ok (equalp (ascii-octets "foob")
                  (secrets-protocol:parse-otpauth-uri "otpauth://totp/al?secret=MZXW6YQ"))))))

(deftest-parametrize bad-otpauth-uri
    ((uri)
     ("")
     ("https://totp/al?secret=MZXW6YQ")
     ("otpauth://motp/al?secret=MZXW6YQ")
     ("otpauth://totp/?secret=MZXW6YQ")
     ("otpauth://totp?secret=MZXW6YQ")
     ("otpauth://totp/al")
     ("otpauth://totp/al?secret")
     ("otpauth://totp/al?secret=MZXW6YQ1")
     ("otpauth://totp/al?secret=MZXW6YQ&digits=5")
     ("otpauth://totp/al?secret=MZXW6YQ&digits=six")
     ("otpauth://totp/al?secret=MZXW6YQ&digits")
     ("otpauth://totp/al?secret=MZXW6YQ&period=0")
     ("otpauth://totp/al?secret=MZXW6YQ&algorithm=MD5")
     ;; the counter is required for hotp
     ("otpauth://hotp/al?secret=MZXW6YQ")
     ("otpauth://hotp/al?secret=MZXW6YQ&counter=-1"))
  (let ((condition (handler-case (secrets-protocol:parse-otpauth-uri uri)
                     (secrets-protocol:secrets-error (c) c))))
    (ok (typep condition 'secrets-protocol:secrets-error))
    ;; the URI holds the secret: it stays out of logs
    (ng (search "MZXW6YQ" (princ-to-string condition)))))

(deftest otpauth-uri-refuses-a-colon
  ;; the colon separates issuer and account in the label
  (ok (signals (secrets-protocol:otpauth-uri *rfc-secret* :account "a:b")
               'secrets-protocol:secrets-error))
  (ok (signals (secrets-protocol:otpauth-uri *rfc-secret* :account "a" :issuer "b:c")
               'secrets-protocol:secrets-error))
  (ok (signals (secrets-protocol:otpauth-uri *rfc-secret* :account "")
               'secrets-protocol:secrets-error)))
