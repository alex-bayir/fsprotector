use std::convert::TryInto;
use std::env;
use std::fs;
use std::process::Command;

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else if len <= 0xFFFF {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(val.len()));
    out.extend_from_slice(val);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &items.concat())
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x31, &items.concat())
}

fn der_int(v: u32) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 3 && bytes[start] == 0 {
        start += 1;
    }
    let mut out = Vec::new();
    if bytes[start] & 0x80 != 0 {
        out.push(0x00);
    }
    out.extend_from_slice(&bytes[start..]);
    der_tlv(0x02, &out)
}

fn der_bmp_str(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        bytes.extend_from_slice(&u.to_be_bytes());
    }
    der_tlv(0x1E, &bytes)
}

fn utf16le_null(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((s.len() + 1) * 2);
    for u in s.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

fn sha256_bytes(data: &[u8]) -> Vec<u8> {
    let tmp = "/tmp/catgen_hash.tmp";
    fs::write(tmp, data).unwrap();
    let out = Command::new("sha256sum").arg(tmp).output().unwrap();
    let _ = fs::remove_file(tmp);
    let hex_str = String::from_utf8_lossy(&out.stdout);
    let hex = hex_str.split_whitespace().next().unwrap();
    (0..32)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn is_pe_file(data: &[u8]) -> bool {
    data.len() >= 0x100 && &data[0..2] == b"MZ"
}

fn calc_file_digest(data: &[u8]) -> Vec<u8> {
    if !is_pe_file(data) {
        return sha256_bytes(data);
    }
    let pe_off = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    let csum_off = pe_off + 88;
    let cert_off = pe_off + 168;
    let cert_rva = u32::from_le_bytes(data[cert_off..cert_off + 4].try_into().unwrap()) as usize;
    let end_pe = if cert_rva > 0 { cert_rva } else { data.len() };

    let mut pe_region = Vec::with_capacity(end_pe);
    pe_region.extend_from_slice(&data[..csum_off]);
    pe_region.extend_from_slice(&data[csum_off + 4..cert_off]);
    pe_region.extend_from_slice(&data[cert_off + 8..end_pe]);
    sha256_bytes(&pe_region)
}

fn cat_name_value(name: &str, flags: u32, val: &str) -> Vec<u8> {
    let oid = vec![0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x02, 0x01];
    let seq = der_seq(&[
        der_bmp_str(name),
        der_int(flags),
        der_tlv(0x04, &utf16le_null(val)),
    ]);
    der_seq(&[oid, der_set(&[seq])])
}

fn build_subject(path: &str, tag: &str) -> Vec<u8> {
    let data = fs::read(path).expect("Failed to read input file");
    let is_pe = is_pe_file(&data);
    let fname = std::path::Path::new(path)
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_lowercase();
    let digest = calc_file_digest(&data);

    // 1.3.6.1.4.1.311.2.1.4 (SPC_INDIRECT_DATA_OBJID)
    let oid_indirect = vec![0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
    // 1.3.6.1.4.1.311.2.1.30 (SPC_SIPINFO_OBJID)
    let oid_sip_info = vec![0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x1E];
    // 2.16.840.1.101.3.4.2.1 (SHA-256)
    let oid_sha256 = vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

    // GUID SIP-провайдера (в little-endian бинарном виде):
    // PE SIP:   {C689AAB8-8E78-11D0-8C47-00C04FC295EE}
    // Flat SIP: {DE351A42-8E59-11D0-8C47-00C04FC295EE}
    let (sip_guid_bytes, sip_guid_str) = if is_pe {
        (
            vec![
                0xB8, 0xAA, 0x89, 0xC6, 0x78, 0x8E, 0xD0, 0x11,
                0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE,
            ],
            "{C689AAB8-8E78-11D0-8C47-00C04FC295EE}",
        )
    } else {
        (
            vec![
                0x42, 0x1A, 0x35, 0xDE, 0x59, 0x8E, 0xD0, 0x11,
                0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE,
            ],
            "{DE351A42-8E59-11D0-8C47-00C04FC295EE}",
        )
    };

    // SpcSipInfo ::= SEQUENCE { dwSipVersion (0x10000), gSIPGuid (16 bytes), dwReserved1..5 (0) }
    let spc_sip_info = der_seq(&[
        der_int(0x00010000),
        der_tlv(0x04, &sip_guid_bytes),
        der_int(0),
        der_int(0),
        der_int(0),
        der_int(0),
        der_int(0),
    ]);

    let indirect = der_seq(&[
        der_seq(&[oid_sip_info, spc_sip_info]),
        der_seq(&[der_seq(&[oid_sha256, vec![0x05, 0x00]]), der_tlv(0x04, &digest)]),
    ]);
    let attr_indirect = der_seq(&[oid_indirect, der_set(&[indirect])]);

    // 1.3.6.1.4.1.311.12.2.2 (CAT_MEMBERINFO_OBJID)
    let oid_member = vec![0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x02, 0x02];
    let member_info = der_seq(&[der_bmp_str(sip_guid_str), der_int(0x200)]);
    let attr_member = der_seq(&[oid_member, der_set(&[member_info])]);

    // 1.3.6.1.4.1.311.12.2.3 (CAT_MEMBERINFO2_OBJID — обязателен для SHA-256 каталогов)
    let oid_member2 = vec![0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x02, 0x03];
    let attr_member2 = der_seq(&[oid_member2, der_set(&[der_seq(&[])])]);

    let attr_file = cat_name_value("File", 0x10010001, &fname);
    let attr_os = cat_name_value("OSAttr", 0x10010001, "2:10.0");

    let tag_bytes = utf16le_null(tag);

    der_seq(&[
        der_tlv(0x04, &tag_bytes),
        der_set(&[attr_indirect, attr_member, attr_member2, attr_file, attr_os]),
    ])
}



fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!("Usage: {} <file1> <file2> <out_unsigned.cat>", args[0]);
        std::process::exit(1);
    }

    let oid_ctl = vec![0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x01];
    let oid_cat_list = vec![0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x01];
    let oid_sha256 = vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    let oid_signed_data = vec![0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

    let subj1 = build_subject(&args[1], "FSPROT_1");
    let subj2 = build_subject(&args[2], "FSPROT_2");

    let ext_os = cat_name_value("OS", 0x10010001, "10_X64");
    let ctl_extensions = der_tlv(0xA0, &der_seq(&[ext_os]));

    let ctl = der_seq(&[
        der_seq(&[oid_cat_list]),
        der_tlv(0x04, b"FSPROTECTOR_CAT1"),
        der_int(1),
        der_tlv(0x17, b"261201000000Z"),
        der_seq(&[oid_sha256.clone(), vec![0x05, 0x00]]),
        der_seq(&[subj1, subj2]),
        ctl_extensions,
    ]);

    let encap = der_seq(&[oid_ctl, der_tlv(0xA0, &der_tlv(0x04, &ctl))]);
    let signed_data = der_seq(&[
        der_int(1),
        der_set(&[der_seq(&[oid_sha256, vec![0x05, 0x00]])]),
        encap,
        der_set(&[]),
    ]);

    let content_info = der_seq(&[oid_signed_data, der_tlv(0xA0, &signed_data)]);
    fs::write(&args[3], content_info).expect("Failed to write unsigned .cat");
}

