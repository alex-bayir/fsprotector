read -rp "ip: " ip && \
scp localhost-pk.der root@$ip:/vmfs/volumes/datastore1/certs/ && \
ssh root@$ip 'cd /vmfs/volumes/datastore1/test/ && echo -e 'uefi.allowAuthBypass = "TRUE"\\\\nuefi.secureBoot.PKDefault.file0 = "/vmfs/volumes/datastore1/certs/localhost-pk.der"' >> test.vmx && rm -f test.nvram && grep uefi test.vmx'