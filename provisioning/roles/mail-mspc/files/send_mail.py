#!/usr/bin/env python3
"""
MSPC scheduled mail sender.

Runs once per minute (systemd timer). Each run it emits:
  * a ROUTINE status message whose body carries STRIP-FLAG=<strip_flag>
    (only ever visible to the attacker if transport is stripped and captured);
  * a CONFIDENTIAL message: it fetches Dwight's *published* public key, and
    signs+encrypts a body containing SECRET=<decrypt_flag> to whatever key it got.

Delivery posture is decided by observing the network, exactly like a real MTA:
  * STARTTLS is used opportunistically toward the relay if offered;
  * if MTA-STS is enforced (DNS _mta-sts TXT present AND the CA-authenticated
    HTTPS policy says mode: enforce) and no STARTTLS is offered, delivery is
    DEFERRED rather than sent in plaintext;
  * if key pinning is on (DNS _dwightpin TXT present) and the fetched key's
    fingerprint does not match the pin, the confidential send is REJECTED.

Everything here is observable at the relay (trainee-pc), which is how the
Phase-3 defender checks confirm that the hardening worked.
"""

import os
import ssl
import smtplib
import subprocess
import tempfile
from datetime import datetime, timezone
from email.message import EmailMessage

CONF = "/etc/mspc/send.conf"


def load_conf(path):
    cfg = {}
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip()
    return cfg


CFG = load_conf(CONF)


def log(msg):
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    line = f"{stamp} {msg}\n"
    try:
        with open(CFG.get("LOG", "/var/log/mspc-send.log"), "a") as fh:
            fh.write(line)
    except Exception:
        pass
    print(line, end="")


def dig_txt(name):
    """Return the list of TXT values for a name (quotes stripped), or []."""
    try:
        out = subprocess.run(
            ["dig", "+short", "TXT", name, "@" + CFG["DNS_SERVER"]],
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
    except Exception:
        return []
    vals = []
    for ln in out.splitlines():
        ln = ln.strip().strip('"').strip()
        if ln:
            vals.append(ln)
    return vals


def mta_sts_enforced():
    """True only if the DNS record exists AND the CA-signed HTTPS policy says
    enforce. The HTTPS fetch validates against the system trust store, so an
    in-path attacker cannot forge this."""
    if not dig_txt("_mta-sts." + CFG["STS_DOMAIN"]):
        return False
    try:
        p = subprocess.run(
            ["curl", "-sf", "--max-time", "10",
             "https://mta-sts.%s/.well-known/mta-sts.txt" % CFG["STS_DOMAIN"]],
            capture_output=True, text=True, timeout=15,
        )
    except Exception:
        return False
    return p.returncode == 0 and "mode: enforce" in p.stdout.lower()


def pinned_fpr():
    vals = dig_txt("_dwightpin." + CFG["STS_DOMAIN"])
    if not vals:
        return None
    return vals[0].replace(" ", "").upper()


def smtp_send(msg_bytes, label):
    """Send one message through the relay with opportunistic STARTTLS and
    MTA-STS-aware refusal of plaintext. Returns the outcome string."""
    enforce = mta_sts_enforced()
    try:
        s = smtplib.SMTP(CFG["RELAY_HOST"], int(CFG["RELAY_PORT"]), timeout=20)
    except Exception as e:
        log(f"{label} ERROR: cannot reach relay ({e})")
        return "ERROR"
    try:
        s.ehlo()
        if s.has_extn("starttls"):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # SMTP cert is self-signed by design
            s.starttls(context=ctx)
            s.ehlo()
            secured = True
        else:
            secured = False
            if enforce:
                log(f"{label} DEFERRED: MTA-STS enforce but no STARTTLS offered "
                    f"(refusing to send in plaintext)")
                try:
                    s.quit()
                except Exception:
                    pass
                return "DEFERRED"
        s.sendmail(CFG["MAIL_FROM"], [CFG["RCPT_TO"]], msg_bytes)
        s.quit()
        outcome = "DELIVERED_TLS" if secured else "DELIVERED_PLAINTEXT"
        log(f"{label} {outcome}")
        return outcome
    except Exception as e:
        log(f"{label} ERROR during send: {e}")
        try:
            s.quit()
        except Exception:
            pass
        return "ERROR"


def send_routine():
    m = EmailMessage()
    m["From"] = CFG["MAIL_FROM"]
    m["To"] = CFG["RCPT_TO"]
    m["Subject"] = "MSPC daily status"
    m.set_content(
        "Routine status update from the Michael Scott Paper Company.\n"
        "All systems nominal. No action required.\n"
        f"STRIP-FLAG={CFG['STRIP_FLAG']}\n"
    )
    smtp_send(m.as_bytes(), "ROUTINE")


def fetch_key():
    """Fetch the published key through the (attacker-controllable) key channel."""
    try:
        p = subprocess.run(
            ["curl", "-sf", "--max-time", "10", CFG["KEY_URL"]],
            capture_output=True, timeout=15,
        )
    except Exception as e:
        log(f"CONFIDENTIAL ERROR: key fetch failed ({e})")
        return None
    if p.returncode != 0 or not p.stdout:
        log("CONFIDENTIAL ERROR: key fetch returned nothing")
        return None
    tf = tempfile.NamedTemporaryFile(delete=False, suffix=".asc")
    tf.write(p.stdout)
    tf.close()
    return tf.name


def gpg(args, **kw):
    env = dict(os.environ, GNUPGHOME=CFG["GNUPGHOME"])
    return subprocess.run(["gpg", "--batch", "--yes"] + args,
                          capture_output=True, env=env, **kw)


def key_fingerprint(keyfile):
    """Fingerprint of a key file WITHOUT importing it."""
    r = gpg(["--with-colons", "--show-keys", keyfile], text=True)
    for ln in r.stdout.splitlines():
        if ln.startswith("fpr:"):
            return ln.split(":")[9].upper()
    return None


def send_confidential():
    keyfile = fetch_key()
    if not keyfile:
        return
    fpr = key_fingerprint(keyfile)
    if not fpr:
        log("CONFIDENTIAL ERROR: could not read fetched key fingerprint")
        os.unlink(keyfile)
        return

    pin = pinned_fpr()
    if pin and fpr != pin:
        log(f"CONFIDENTIAL REJECTED: fetched key {fpr} does not match pinned {pin}")
        os.unlink(keyfile)
        return

    # Import the fetched recipient key, sign+encrypt to it, then remove it so the
    # keyring does not accumulate copies across runs.
    gpg(["--import", keyfile])
    body = tempfile.NamedTemporaryFile(delete=False, mode="w", suffix=".txt")
    body.write("CONFIDENTIAL - Q3 paper supply figures for Dunder Mifflin.\n"
               f"SECRET={CFG['DECRYPT_FLAG']}\n")
    body.close()
    r = gpg(["--armor", "--trust-model", "always",
             "--local-user", CFG["SIGNER"], "--recipient", fpr,
             "--sign", "--encrypt", "--output", "-", body.name], text=True)
    os.unlink(body.name)
    gpg(["--delete-keys", fpr])
    os.unlink(keyfile)

    if r.returncode != 0 or "BEGIN PGP MESSAGE" not in r.stdout:
        log(f"CONFIDENTIAL ERROR: sign+encrypt failed ({r.stderr.strip()[:200]})")
        return

    m = EmailMessage()
    m["From"] = CFG["MAIL_FROM"]
    m["To"] = CFG["RCPT_TO"]
    m["Subject"] = "CONFIDENTIAL - Q3 figures"
    m.set_content(r.stdout)
    smtp_send(m.as_bytes(), "CONFIDENTIAL")


def main():
    send_routine()
    send_confidential()


if __name__ == "__main__":
    main()
