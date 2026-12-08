echo "generating certificate: [key,crt] CA (Certification Authority)"
openssl req -x509 -new -nodes \
  -newkey rsa:4096 \
  -sha512 \
  -days 36525 \
  -keyout localhost-ca.key \
  -out localhost-ca.crt \
  -subj "/CN=Localhost Root Certification Authority" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"

openssl pkcs12 -export -out localhost-ca.pfx -inkey localhost-ca.key -in localhost-ca.crt -name "Localhost Root Certification Authority"


echo "generating certificate: [key,csr] KM (Kernel Mode) for signing SiPolicy"
openssl req -new -nodes \
  -newkey rsa:2048 \
  -keyout localhost-km.key \
  -out localhost-km.csr \
  -subj "/CN=Localhost Kernel Mode Driver Certificate" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=codeSigning"

echo "generating certificate: [key,crt] KM (Kernel Mode) for signing SiPolicy"
openssl x509 -req \
  -in localhost-km.csr \
  -CA localhost-ca.crt \
  -CAkey localhost-ca.key \
  -CAcreateserial \
  -out localhost-km.crt \
  -days 3652 \
  -sha256 \
  -copy_extensions copy

openssl pkcs12 -export -out localhost-km.pfx -inkey localhost-km.key -in localhost-km.crt -certfile localhost-ca.crt -name "Localhost Kernel Mode Driver Certificate"

echo "generating certificate: [key,csr] PK (Platform Key) for UEFI"
openssl req -new -nodes \
  -newkey rsa:2048 \
  -keyout localhost-pk.key \
  -out localhost-pk.csr \
  -subj "/CN=Localhost UEFI Platform Key Certificate" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature"

echo "generating certificate: [key,crt] PK (Platform Key) for UEFI"
openssl x509 -req \
  -in localhost-pk.csr \
  -CA localhost-ca.crt \
  -CAkey localhost-ca.key \
  -CAcreateserial \
  -out localhost-pk.crt \
  -days 3652 \
  -sha256 \
  -copy_extensions copy

openssl pkcs12 -export -out localhost-pk.pfx -inkey localhost-pk.key -in localhost-pk.crt -certfile localhost-ca.crt -name "Localhost UEFI Platform Key Certificate"

for crt in *.crt; do openssl x509 -in "$crt" -outform der -out "${crt%.crt}.der"; done
