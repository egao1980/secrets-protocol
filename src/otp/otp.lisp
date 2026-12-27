(in-package #:secrets-protocol)

;;; One-time passwords: HOTP (RFC 4226), TOTP (RFC 6238) and the otpauth URIs
;;; authenticator apps read from a QR code (Google Authenticator's Key Uri
;;; Format). A secret is octets, or the base32 string the apps use.

(deftype otp-digits () '(integer 6 8))
(deftype otp-algorithm () '(member :sha1 :sha256 :sha512))
(deftype otp-counter () '(unsigned-byte 64))

(defun %otp-secret-octets (secret)
  (let ((octets (etypecase secret
                  (string
                   (handler-case (encoding-protocol:decode (remove #\- secret)
                                                           :encoding :base32)
                     (encoding-protocol:encoding-error (c)
                       (error 'secrets-error :message "OTP secret is not base32"
                                             :cause c))))
                  (vector secret))))
    (when (zerop (length octets))
      (error 'secrets-error :message "OTP secret is empty"))
    (coerce octets '(simple-array (unsigned-byte 8) (*)))))

(defun make-otp-secret (&key (algorithm :sha1))
  "A new random secret for one user, base32 without padding. As long as the
output of ALGORITHM's HMAC, as RFC 4226 and RFC 6238 recommend."
  (check-type algorithm otp-algorithm)
  (encoding-protocol:encode
   (random-bytes (ecase algorithm (:sha1 20) (:sha256 32) (:sha512 64)))
   :encoding :base32 :pad nil))

(defun hotp (secret counter &key (digits 6) (algorithm :sha1))
  "The RFC 4226 one-time password of SECRET for COUNTER, a string of DIGITS
(6 to 8) digits. SECRET is octets or base32 (spaces, hyphens, lower case and
missing padding are fine). ALGORITHM is :sha1, :sha256 or :sha512."
  (check-type counter otp-counter)
  (check-type digits otp-digits)
  (check-type algorithm otp-algorithm)
  (let ((message (make-array 8 :element-type '(unsigned-byte 8))))
    (dotimes (i 8)
      (setf (aref message i) (ldb (byte 8 (* 8 (- 7 i))) counter)))
    (let* ((mac (crypto-protocol:hmac (%otp-secret-octets secret) message
                                      :algorithm algorithm))
           (offset (logand #xf (aref mac (1- (length mac)))))
           ;; four octets from OFFSET, without the sign bit (RFC 4226 5.3)
           (truncated (logior (ash (logand #x7f (aref mac offset)) 24)
                              (ash (aref mac (+ offset 1)) 16)
                              (ash (aref mac (+ offset 2)) 8)
                              (aref mac (+ offset 3)))))
      (format nil "~v,'0d" digits (mod truncated (expt 10 digits))))))

(defun %totp-step (time period)
  (check-type time (integer 0))
  (check-type period (integer 1))
  (values (floor time period)))

(defun %otp-now ()
  (datetime-protocol:instant-seconds (datetime-protocol:now)))

(defun totp (secret &key (time (%otp-now)) (period 30) (digits 6) (algorithm :sha1))
  "The RFC 6238 one-time password of SECRET at TIME, in Unix seconds (now by
default): HOTP with the number of the PERIOD-second step as the counter."
  (hotp secret (%totp-step time period) :digits digits :algorithm algorithm))

(defun %verify-otp (secret code first last digits algorithm)
  "The lowest counter from FIRST to LAST whose password is CODE, or NIL. Goes
through all of them, whichever matches."
  (check-type code string)
  (when (and (= digits (length code))
             (every (lambda (char) (find char "0123456789")) code))
    (loop with match = nil
          for counter from first to last
          for expected = (hotp secret counter :digits digits :algorithm algorithm)
          do (when (and (constant-time-equal code expected) (null match))
               (setf match counter))
          finally (return match))))

(defun verify-hotp (secret code counter
                    &key (look-ahead 0) (digits 6) (algorithm :sha1))
  "The counter CODE belongs to, from COUNTER to COUNTER + LOOK-AHEAD, or NIL.
After a match store the value plus one as the next COUNTER, so that the code
cannot be used again. LOOK-AHEAD resynchronises a token whose button was
pressed without a login (RFC 4226 7.4). A malformed CODE is NIL. Limit the
attempts per user: a code has few digits."
  (check-type counter otp-counter)
  (check-type look-ahead (integer 0))
  (check-type digits otp-digits)
  (%verify-otp secret code counter (min (+ counter look-ahead) (1- (expt 2 64)))
               digits algorithm))

(defun verify-totp (secret code &key (time (%otp-now)) (period 30) (window 1) after
                                  (digits 6) (algorithm :sha1))
  "The time step CODE belongs to, or NIL. WINDOW is how many steps before and
after the one of TIME (Unix seconds, now by default) are accepted, for clocks
that differ. Store the value per user and pass it as AFTER the next time: a code
must not be accepted twice (RFC 6238 5.2), and only later steps than AFTER are.
A malformed CODE is NIL. Limit the attempts per user: a code has few digits."
  (check-type window (integer 0))
  (check-type after (or null (integer 0)))
  (check-type digits otp-digits)
  (let* ((step (%totp-step time period))
         (first (max 0 (- step window) (if after (1+ after) 0))))
    (%verify-otp secret code first (+ step window) digits algorithm)))

;;; otpauth://TYPE/ISSUER:ACCOUNT?secret=BASE32&issuer=ISSUER&...

(defun %check-otpauth-name (what value)
  (when (or (string= value "") (find #\: value))
    (error 'secrets-error
           :message (format nil "otpauth ~a ~s is empty or has a colon" what value))))

(defun otpauth-uri (secret &key (type :totp) account issuer (algorithm :sha1)
                             (digits 6) (period 30) (counter 0))
  "The otpauth URI that gives SECRET to an authenticator app, usually as a QR
code. ACCOUNT (required) and ISSUER are what the app shows. TYPE is :totp, with
PERIOD, or :hotp, with COUNTER. ALGORITHM, DIGITS and PERIOD appear when they
are not the default. The URI holds the secret: do not log it."
  (check-type type (member :totp :hotp))
  (check-type account string)
  (check-type issuer (or null string))
  (check-type algorithm otp-algorithm)
  (check-type digits otp-digits)
  (check-type period (integer 1))
  (check-type counter otp-counter)
  (%check-otpauth-name "account" account)
  (when issuer (%check-otpauth-name "issuer" issuer))
  (let ((parameters
          `(("secret" . ,(encoding-protocol:encode (%otp-secret-octets secret)
                                                   :encoding :base32 :pad nil))
            ,@(when issuer `(("issuer" . ,issuer)))
            ,@(when (eq type :hotp) `(("counter" . ,(princ-to-string counter))))
            ,@(unless (eq algorithm :sha1) `(("algorithm" . ,(symbol-name algorithm))))
            ,@(unless (= digits 6) `(("digits" . ,(princ-to-string digits))))
            ,@(when (and (eq type :totp) (/= period 30))
                `(("period" . ,(princ-to-string period)))))))
    (format nil "otpauth://~(~a~)/~@[~a:~]~a?~a"
            type
            (and issuer (quri:url-encode issuer))
            (quri:url-encode account)
            (quri:url-encode-params parameters))))

(defun %otpauth-error (what)
  "Signals SECRETS-ERROR. WHAT never quotes the URI, which holds the secret."
  (error 'secrets-error :message (format nil "otpauth URI: ~a" what)))

(defun %otpauth-integer (parameters name default type)
  "Parameter NAME as an integer of TYPE; DEFAULT when it is not there."
  (let ((entry (assoc name parameters :test #'string=)))
    (if (null entry)
        default
        (let ((value (and (cdr entry)
                          (every #'digit-char-p (cdr entry))
                          (parse-integer (cdr entry) :junk-allowed t))))
          (if (typep value type)
              value
              (%otpauth-error (format nil "bad ~a" name)))))))

(defun %otpauth-label (path)
  "ACCOUNT and ISSUER (or NIL) of a label, /ISSUER:ACCOUNT or /ACCOUNT."
  (let* ((label (handler-case (encoding-protocol:percent-decode
                               (string-left-trim "/" (or path "")) :lenient t)
                  (encoding-protocol:encoding-error () (%otpauth-error "bad label"))))
         (colon (position #\: label))
         (account (string-left-trim " " (subseq label (if colon (1+ colon) 0)))))
    (when (string= account "")
      (%otpauth-error "no account"))
    (values account (and colon (subseq label 0 colon)))))

(defun parse-otpauth-uri (uri)
  "The secret in URI, as octets, and a plist of the rest: :TYPE, :ACCOUNT, :ISSUER,
:ALGORITHM, :DIGITS and :PERIOD (or :COUNTER for :hotp), the arguments of
OTPAUTH-URI. The issuer parameter wins over the one in the label. A URI that is
not otpauth, or has no secret or a bad value, signals SECRETS-ERROR."
  (check-type uri string)
  (let* ((parsed (handler-case (quri:uri uri)
                   (quri:uri-error () (%otpauth-error "not a URI"))))
         (type (cdr (assoc (quri:uri-host parsed) '(("totp" . :totp) ("hotp" . :hotp))
                           :test #'equalp)))
         (parameters (quri:uri-query-params parsed)))
    (flet ((parameter (name)
             (cdr (assoc name parameters :test #'string=))))
      (unless (equalp "otpauth" (quri:uri-scheme parsed))
        (%otpauth-error "the scheme is not otpauth"))
      (unless type
        (%otpauth-error "the type is neither totp nor hotp"))
      (multiple-value-bind (account label-issuer) (%otpauth-label (quri:uri-path parsed))
        (let ((algorithm (cdr (assoc (or (parameter "algorithm") "SHA1")
                                     '(("SHA1" . :sha1) ("SHA256" . :sha256)
                                       ("SHA512" . :sha512))
                                     :test #'string-equal))))
          (unless algorithm
            (%otpauth-error "unknown algorithm"))
          (values
           (%otp-secret-octets (or (parameter "secret") (%otpauth-error "no secret")))
           (list* :type type :account account
                  :issuer (or (parameter "issuer") label-issuer)
                  :algorithm algorithm
                  :digits (%otpauth-integer parameters "digits" 6 'otp-digits)
                  (if (eq type :totp)
                      (list :period (%otpauth-integer parameters "period" 30 '(integer 1)))
                      (list :counter (or (%otpauth-integer parameters "counter" nil
                                                           'otp-counter)
                                         (%otpauth-error "no counter")))))))))))
