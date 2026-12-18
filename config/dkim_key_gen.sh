#!/bin/sh

usage()
{
    echo "   usage: ${0} <example.com> [haraka username]" 2>&1
    echo 2>&1
    exit 1
}

DOMAIN="$1"
if [ -z "$DOMAIN" ]; then usage; fi

# A new directory each time: root must not write through files (or symlinks) in a directory the Haraka user owns
if [ -e "$DOMAIN" ] || [ -L "$DOMAIN" ]; then
    echo "error: ${DOMAIN} exists; move it away to make a new key" >&2
    exit 1
fi
mkdir "$DOMAIN" || exit 1
cd "$DOMAIN" || exit 1

# The selector can be any value that is a valid DNS label
# Create in the common format: mmmYYYY (apr2014)
date '+%h%Y' | tr '[:upper:]' '[:lower:]' > selector

# Generate private and public keys
openssl genrsa -out private 2048
chmod 0400 private
openssl rsa -in private -out public -pubout


DNS_NAME="$(tr -d '\n' < selector)._domainkey"
DNS_ADDRESS="v=DKIM1;p=$(grep -v '^-' public | tr -d '\n')"

# Fold width is arbitrary, any value between 80 and 255 is reasonable
BIND_SPLIT_ADDRESS="$(echo "$DNS_ADDRESS" | fold -w 110 | sed -e 's/^/	"/g; s/$/"/g')"

# Make it really easy to publish the public key in DNS
# by creating a file named 'dns', with instructions
cat > dns <<EO_DKIM_DNS

Add this TXT record to the ${DOMAIN} DNS zone.

${DNS_NAME}    IN   TXT   ${DNS_ADDRESS}


BIND zone file formatted:

${DNS_NAME}    IN   TXT (
${BIND_SPLIT_ADDRESS}
        )

Tell the world that the ONLY mail servers that send mail from this domain are DKIM signed and/or bear our MX and A records.

With SPF:

        SPF "v=spf1 mx a -all"
        TXT "v=spf1 mx a -all"

With DMARC:

_dmarc  TXT "v=DMARC1; p=reject; adkim=s; aspf=r; rua=mailto:dmarc-feedback@${DOMAIN}; ruf=mailto:dmarc-feedback@${DOMAIN}; pct=100"

For more information about DKIM and SPF policy,
the documentation within each plugin contains a longer discussion and links to more detailed information:

   haraka -h dkim
   haraka -h spf

EO_DKIM_DNS

cd ..

# Haraka reads the key after it drops privileges to smtp.ini's user. Last, so root never writes into a
# directory the user already owns (a planted symlink would redirect the write).
if [ -n "$2" ]; then
    chown -R "$2" "$DOMAIN" || exit 1
elif [ "$(id -u)" = 0 ]; then
    echo "warning: ${DOMAIN}/private is readable only by root; run: chown -R <haraka user> ${DOMAIN}" >&2
fi
