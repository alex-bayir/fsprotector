# Создание сертификатов

## 1. Create A Root CA Certificate

Корневой сертификат CA является корнем доверия. Как только сертификат корня CA будет доверен, все сертификаты, выданные корневым сертификатом CA, также будут пользоваться доверием, за исключением тех сертификатов в CRL CA. Но пока нам не нужно заботиться о CRL.

Запустите Powershell в качестве администратора:

```powershell
$cert_params = @{
    Type = 'Custom'
    Subject = 'CN=Localhost Root Certification Authority'
    FriendlyName = 'Localhost Root Certification Authority'
    TextExtension = '2.5.29.19={text}CA=1'
    HashAlgorithm = 'sha512'
    KeyLength = 4096
    KeyAlgorithm = 'RSA'
    KeyUsage = 'CertSign','CRLSign'
    KeyExportPolicy = 'Exportable'
    NotAfter = (Get-Date).AddYears(100)
    CertStoreLocation = 'Cert:\LocalMachine\My'
}

$root_cert = New-SelfSignedCertificate @cert_params
```

где 

1. `TextExtension`

   * `2.5.29.19` Это OID, который представляет собой `Basic Constraints`.

   * `CA=1` Это означает, что новый сертификат является сертификатом CA.

   * Вы так же можете добавить `&pathlength=x` после `CA=1` где `x` редставляет собой количество промежуточных сертификатов ЦА, которые могут следовать по действительному пути сертификации.

    Например, если вы добавляете `&pathlength=2`, это означает, что действительный путь сертификации может только в лучшем случае до тех пор, пока

     ```
     [+] "Localhost Root Certification Authority"
      |- [+] "Intermediate CA 1"
          |- [+] "Intermediate CA 2"
     ```

    Если есть `Intermediate CA 3` выпущенный `Intermediate CA 2`, он не будет доверять. Разумеется, `Intermediate CA 2` по-прежнему может выдавать сертификаты, не являющиеся сертификатами ЦС.

    Если `pathlength` не указан, нет предела длины для действительного пути сертификации.

После двух команд вы можете открыть `certlm.msc` и увидеть недавно сгенерированные сертификаты в `Personal\Certificates` с приватным ключом и в `Intermediate Certification Authority\Certificates` без закрытого ключа. 

Вы можете перенести последний сертификат в область `Trusted Root Certification Authority\Certificates`, чтобы доверять ему.

## 2. Создание Kernel Mode Code-Sign сертификата

Мы используем недавно созданный корневой сертификат CA для выдачи сертификата без CA, который будет использоваться для регистрации всех драйверов режима ядра.

```powershell
$cert_params = @{
    Type = 'CodeSigningCert'
    Subject = 'CN=Localhost Kernel Mode Driver Certificate'
    FriendlyName = 'Localhost Kernel Mode Driver Certificate'
    TextExtension = '2.5.29.19={text}CA=0'
    Signer = $root_cert
    HashAlgorithm = 'sha256'
    KeyLength = 2048
    KeyAlgorithm = 'RSA'
    KeyUsage = 'DigitalSignature'
    KeyExportPolicy = 'Exportable'
    NotAfter = (Get-Date).AddYears(10)
    CertStoreLocation = 'Cert:\LocalMachine\My'
}

$km_cert = New-SelfSignedCertificate @cert_params
```

После двух команд вы можете открыть `certlm.msc` и увидеть недавно сгенерированный сертификат в `Personal\Certificates` с приватным ключом.

## 3. Создание UEFI Platform Key Certificate

Мы используем недавно созданный корневой сертификат CA для выдачи сертификата, не относящегося к CA, который будет использоваться в качестве UEFI Platform Key.

```powershell
$cert_params = @{
    Type = 'Custom'
    Subject = 'CN=Localhost UEFI Platform Key Certificate'
    FriendlyName = 'Localhost UEFI Platform Key Certificate'
    TextExtension = '2.5.29.19={text}CA=0'
    Signer = $root_cert
    HashAlgorithm = 'sha256'
    KeyLength = 2048
    KeyAlgorithm = 'RSA'
    KeyUsage = 'DigitalSignature'
    KeyExportPolicy = 'Exportable'
    NotAfter = (Get-Date).AddYears(10)
    CertStoreLocation = 'Cert:\LocalMachine\My'
}

$pk_cert = New-SelfSignedCertificate @cert_params
```

Опять же, вы можете открыть `certlm.msc` и увидеть недавно сгенерированный сертификат в `Personal\Certificates`  приватным ключом.

## 4. Экспорт сертификатов

Экспортируйте три сертификата, которые мы только что сгенерировали в `Personal\Certificates` от `certlm.msc` к следующим файлам.

```
// self-signed root CA certificate
localhost-root-ca.der
localhost-root-ca.pfx

// kernel mode certificate issued by self-signed root CA
localhost-km.der
localhost-km.pfx

// UEFI Platform Key certificate issued by self-signed root CA
localhost-pk.der
localhost-pk.pfx
```

Обратите внимание, что `*.der` DER-кодированные файлы сертификатов без закрытого ключа. И `*.pfx` это файлы сертификатов с приватным ключом.


## 5. Аналог комманд на linux

Скрипт для автоматического создания [certs/make.sh](/certs/make.sh):
```bash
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
```