import os
import shlex
import subprocess
import tempfile

from modules.log_bridge import log_error


# Canned AD recon filters used by the `preset` parameter.
_PRESET_FILTERS = {
    "users": "(&(objectCategory=person)(objectClass=user))",
    "computers": "(objectClass=computer)",
    "groups": "(objectClass=group)",
    "gpos": "(objectClass=groupPolicyContainer)",
    "kerberoastable": "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))",
    "asreproastable": "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))",
    "domain_admins": "(&(objectClass=group)(cn=Domain Admins))",
    "trusted_for_delegation": "(userAccountControl:1.2.840.113556.1.4.803:=524288)",
}

_VALID_SCOPES = {"base", "one", "sub", "children"}
_VALID_LDIF = {"L", "LL", "LLL"}


def handle_ldapsearch(args):
    target = args.get("target", "")
    base = args.get("base", "")
    ldap_filter = args.get("filter", "")
    bind_dn = args.get("bind_dn", "")
    password = args.get("password", "")
    scope = args.get("scope", "sub")
    attributes = args.get("attributes", "")
    port = args.get("port", 389)
    use_ssl = bool(args.get("use_ssl", False))
    start_tls = bool(args.get("start_tls", False))
    paged_size = args.get("paged_size")
    sizelimit = args.get("sizelimit")
    timelimit = args.get("timelimit")
    ldif_format = args.get("ldif_format", "")
    sasl_mech = args.get("sasl_mech", "")
    sasl_authid = args.get("sasl_authid", "")
    protocol_version = args.get("protocol_version")
    rootdse = bool(args.get("rootdse", False))
    preset = args.get("preset", "")
    timeout = int(args.get("timeout", 120) or 120)
    extra_args = args.get("extra_args", "")

    if not target:
        return "Error: 'target' parameter is required"

    # rootDSE convenience overrides base/scope/filter/attributes.
    if rootdse:
        base = ""
        scope = "base"
        ldap_filter = "(objectClass=*)"
        if not attributes:
            attributes = "namingContexts,defaultNamingContext,supportedSASLMechanisms,supportedLDAPVersion,currentTime"

    # Preset only sets a default filter; explicit filter wins.
    if preset and not ldap_filter:
        pf = _PRESET_FILTERS.get(preset.lower())
        if pf:
            ldap_filter = pf

    if not ldap_filter:
        ldap_filter = "(objectClass=*)"

    cmd = ["ldapsearch"]

    # URI / transport.
    if use_ssl:
        cmd.extend(["-H", f"ldaps://{target}:{port}"])
    else:
        cmd.extend(["-H", f"ldap://{target}:{port}"])
        if start_tls:
            cmd.append("-ZZ")  # mandatory StartTLS

    # Protocol version.
    if protocol_version in (2, 3, "2", "3"):
        cmd.extend(["-P", str(protocol_version)])

    # Authentication. SASL takes precedence; otherwise simple bind (-x).
    pw_file_path = None
    try:
        if sasl_mech:
            cmd.extend(["-Y", sasl_mech])
            if sasl_authid:
                cmd.extend(["-U", sasl_authid])
        else:
            cmd.append("-x")
            if bind_dn:
                cmd.extend(["-D", bind_dn])
                if password:
                    # Write password to a 0600 temp file and pass with -y
                    # to avoid leaking it via ps/proc.
                    fd, pw_file_path = tempfile.mkstemp(prefix="ow_ldap_", text=False)
                    try:
                        os.write(fd, password.encode("utf-8"))
                    finally:
                        os.close(fd)
                    try:
                        os.chmod(pw_file_path, 0o600)
                    except OSError:
                        pass
                    cmd.extend(["-y", pw_file_path])

        # Base / scope.
        if base or rootdse:
            cmd.extend(["-b", base])
        if scope in _VALID_SCOPES and scope != "sub":
            cmd.extend(["-s", scope])

        # Limits.
        if sizelimit is not None:
            try:
                cmd.extend(["-z", str(int(sizelimit))])
            except (TypeError, ValueError):
                pass
        if timelimit is not None:
            try:
                cmd.extend(["-l", str(int(timelimit))])
            except (TypeError, ValueError):
                pass

        # Paged results control.
        if paged_size:
            try:
                n = int(paged_size)
                if n > 0:
                    cmd.extend(["-E", f"pr={n}/noprompt"])
            except (TypeError, ValueError):
                pass

        # LDIF formatting.
        if ldif_format in _VALID_LDIF:
            cmd.append("-" + ldif_format)

        # Raw passthrough.
        if extra_args:
            try:
                cmd.extend(shlex.split(extra_args))
            except ValueError as e:
                return f"Error: could not parse extra_args ({e})"

        # Filter must come before requested attribute list.
        cmd.append(ldap_filter)

        if attributes:
            for attr in attributes.split(","):
                a = attr.strip()
                if a and not any(c.isspace() for c in a):
                    cmd.append(a)

        try:
            # shell=False — cmd is already a list, no injection risk.
            result = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return f"Error: ldapsearch timed out after {timeout}s."
        except FileNotFoundError:
            return "Error: ldapsearch not found. Install with: sudo apt install -y ldap-utils"

        output = (result.stdout or "").strip()
        if not output:
            err = (result.stderr or "").strip()
            return f"No results. {err}" if err else "No results. Anonymous bind may be disabled."

        # Truncate at a record boundary (blank line) rather than mid-LDIF.
        max_chars = 6000
        if len(output) > max_chars:
            cut = output.rfind("\n\n", 0, max_chars)
            if cut < max_chars // 2:
                cut = max_chars
            output = output[:cut].rstrip() + "\n\n[... output truncated at record boundary ...]"
        return output

    except Exception as e:
        log_error("ldapsearch handler failed", exception=e, extra={"target": target})
        return f"Error running ldapsearch: {e}"
    finally:
        if pw_file_path:
            try:
                os.unlink(pw_file_path)
            except OSError:
                pass
