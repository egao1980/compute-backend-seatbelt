(in-package #:compute-backend-seatbelt/tests)

;;; compute-backend-seatbelt#4: a confined command opens no terminal but the one
;;; the launcher hands in (SC:CONFINEMENT-TERMINAL). Probes only open the device
;;; (nothing is read or written); the scratch tree is under this checkout.

;;; Every OS: the profile text.

(deftest profile-has-no-terminal
  (let* ((c (sc:make-confinement :writable (list (u "/w/")) :deny-read '()))
         (text (golden-profile c nil)))
    (ng (search "ttys" text) "no pty slave rule")
    (ng (search "pseudo-tty" text))
    (ng (search "/dev/ptmx" text))
    (ok (member (first seatbelt:+seatbelt-terminal-deny+) (profile-lines text) :test #'string=)
        "every terminal is denied")))

(deftest profile-terminal-after-deny
  (let* ((c (sc:make-confinement :writable (list (u "/w/")) :deny-read '()
                                 :terminal "/dev/ttys042"))
         (lines (profile-lines (golden-profile c nil)))
         (deny (position (first seatbelt:+seatbelt-terminal-deny+) lines :test #'string=))
         (own (position "(allow file-read* file-write* file-ioctl (literal \"/dev/ttys042\"))"
                        lines :test #'string=))
         (ctty (position "(allow file-read* file-write* file-ioctl (literal \"/dev/tty\"))"
                         lines :test #'string=)))
    (ok (and deny own ctty (< deny own) (< deny ctty))
        "the launcher's terminal and /dev/tty are allowed after the deny (last match wins)")
    (ok (member :terminal seatbelt:+seatbelt-features+)
        "Seatbelt claims :terminal (on macOS; elsewhere it has no features)")))

;;; macOS: the live probes.

(defun scratch-root ()
  "A fresh scratch directory under this checkout (physical)."
  (physical-dir
   (ensure-directories-exist
    (asdf:system-relative-pathname
     "compute-backend-seatbelt/tests"
     (format nil "scratch-~36r/" (random (expt 36 8) (make-random-state t)))))))

(defmacro with-scratch ((var) &body body)
  `(let ((,var (scratch-root)))
     (unwind-protect (progn ,@body)
       (uiop:delete-directory-tree ,var :validate t :if-does-not-exist :ignore))))

#+sbcl
(progn
  (defun open-pty ()
    "A new pty master (fd) and its slave's device name. The test closes the master."
    (let ((master (sb-alien:alien-funcall
                   (sb-alien:extern-alien "posix_openpt" (function sb-alien:int sb-alien:int))
                   #x0002)))
      (assert (>= master 0))
      (sb-alien:alien-funcall (sb-alien:extern-alien "grantpt" (function sb-alien:int sb-alien:int)) master)
      (sb-alien:alien-funcall (sb-alien:extern-alien "unlockpt" (function sb-alien:int sb-alien:int)) master)
      (values master
              (sb-alien:alien-funcall
               (sb-alien:extern-alien "ptsname" (function sb-alien:c-string sb-alien:int)) master))))

  (defun close-fd (fd)
    (sb-alien:alien-funcall (sb-alien:extern-alien "close" (function sb-alien:int sb-alien:int)) fd))

  (defmacro with-pty ((slave) &body body)
    (let ((master (gensym "MASTER")))
      `(multiple-value-bind (,master ,slave) (open-pty)
         (unwind-protect (progn ,@body)
           (close-fd ,master))))))

(defun open-probe (device direction)
  "sh script: open DEVICE (:in or :out) on fd 3, print OPENED on success."
  (format nil "exec 3~a'~a' && echo OPENED" (if (eq direction :in) "<" ">") device))

(defun unconfined-opens-p (device)
  (search "OPENED" (nth-value 1 (pp:run (sh (open-probe device :in))
                                        :input nil :output :string :error-output :string))))

#+sbcl
(deftest-macos terminal-slave-denied
  (with-pty (slave)
    (ok (unconfined-opens-p slave) "control: the test's own pty slave opens outside the sandbox")
    (with-scratch (root)
      (dolist (read '(:all :system))
        (dolist (direction '(:in :out))
          (multiple-value-bind (code out err)
              (run-in (area-confinement root :read read) (sh (open-probe slave direction)))
            (declare (ignore code))
            (ng (search "OPENED" out) (format nil "READ ~s: ~a ~(~a~) refused" read slave direction))
            (ok (search "Operation not permitted" err) "by the sandbox")))))))

#+sbcl
(deftest-macos controlling-terminal-denied
  (with-scratch (root)
    (if (not (unconfined-opens-p "/dev/tty"))
        (skip "this process has no controlling terminal: /dev/tty cannot be opened anyway")
        (multiple-value-bind (code out err)
            (run-in (area-confinement root) (sh (open-probe "/dev/tty" :in)))
          (declare (ignore code))
          (ng (search "OPENED" out))
          (ok (search "Operation not permitted" err))))))

#+sbcl
(deftest-macos own-terminal-allowed
  (with-pty (mine)
    (with-pty (other)
      (with-scratch (root)
        (let ((c (area-confinement root :terminal mine)))
          (ok (search "OPENED" (nth-value 1 (run-in c (sh (open-probe mine :in)))))
              "the launcher's terminal opens")
          (ok (search "OPENED" (nth-value 1 (run-in c (sh (open-probe mine :out))))))
          (ng (search "OPENED" (nth-value 1 (run-in c (sh (open-probe other :in)))))
              "another terminal stays closed"))))))

#+sbcl
(defun run-on-terminal (confinement device script)
  "Run SCRIPT confined, with DEVICE (a terminal) as stdin. → (values code out err)."
  (sc:with-confined-launch (l *backend* confinement (sh script))
    (with-open-file (in device :direction :io :if-exists :overwrite
                               :element-type '(unsigned-byte 8))
      (let ((p (sb-ext:run-program (first (sc:confined-launch-argv l))
                                   (rest (sc:confined-launch-argv l))
                                   :input in :output :stream :error :stream :wait nil
                                   :directory (sc:confined-launch-directory l)
                                   :environment (mapcar (lambda (c) (format nil "~a=~a" (car c) (cdr c)))
                                                        (sc:confined-launch-env l)))))
        (unwind-protect
             (progn (sb-ext:process-wait p)
               (values (sb-ext:process-exit-code p)
                       (uiop:slurp-stream-string (sb-ext:process-output p))
                       (uiop:slurp-stream-string (sb-ext:process-error p))))
          (sb-ext:process-close p))))))

#+sbcl
(deftest-macos inherited-terminal-ioctl-denied
  ;; A terminal fd the child inherits (stdin) takes no ioctl: no TIOCSTI into it.
  (with-pty (slave)
    (with-scratch (root)
      (multiple-value-bind (code out err)
          (run-on-terminal (area-confinement root) slave "stty -a >/dev/null && echo IOCTL")
        (ng (eql 0 code))
        (ng (search "IOCTL" out) "ioctl on the inherited terminal refused")
        (ok (search "Operation not permitted" err)))
      (ok (search "IOCTL" (nth-value 1 (run-on-terminal (area-confinement root :terminal slave)
                                                        slave "stty -a >/dev/null && echo IOCTL")))
          "with :terminal it is the command's own terminal"))))

(deftest-macos hostile-path-adds-no-rule
  ;; A writable directory whose name holds a quote, parentheses and a newline:
  ;; SBPL-STRING keeps it one literal, so it cannot open the rest of the disk.
  (with-scratch (root)
    (let* ((area (sub root (format nil "q\") (allow default) (\"x~%y/")))
           (outside (write-text (sub root "outside/secret.txt") "secret")))
      (ensure-directories-exist area)
      (multiple-value-bind (code out err)
          (run-in (sc:make-confinement :writable (list area) :read :system)
                  (list "/bin/cat" (ns outside)))
        (ng (eql 0 code))
        (ng (search "secret" out) "the file outside the writable area stays unread")
        (ok (search "Operation not permitted" err)))
      (multiple-value-bind (code out)
          (run-in (sc:make-confinement :writable (list area) :read :system)
                  (sh "echo ok > inside.txt && cat inside.txt"))
        (ok (eql 0 code))
        (ok (equal (format nil "ok~%") out) "the odd directory itself works")))))
