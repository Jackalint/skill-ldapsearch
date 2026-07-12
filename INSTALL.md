---
tool: ldapsearch
check: command -v ldapsearch >/dev/null 2>&1 && ldapsearch -VV 2>&1 | grep -qi ldapsearch
install: sudo apt install -y ldap-utils
uninstall: sudo apt-get remove -y ldap-utils
startup_message: "Installing ldap-utils (OpenLDAP client tools)..."
timeout: 180
---
