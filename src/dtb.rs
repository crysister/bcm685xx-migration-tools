// SPDX-License-Identifier: GPL-2.0-or-later

const FDT_MAGIC: [u8; 4] = [0xd0, 0x0d, 0xfe, 0xed];
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;
const HEADER_BYTES: usize = 40;

fn be_u32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn validate_header(dtb: &[u8]) -> bool {
    if dtb.len() < HEADER_BYTES || dtb[..4] != FDT_MAGIC {
        return false;
    }
    let Some(total) = be_u32(dtb, 4).map(|v| v as usize) else {
        return false;
    };
    let Some(struct_off) = be_u32(dtb, 8).map(|v| v as usize) else {
        return false;
    };
    let Some(strings_off) = be_u32(dtb, 12).map(|v| v as usize) else {
        return false;
    };
    let Some(strings_size) = be_u32(dtb, 32).map(|v| v as usize) else {
        return false;
    };
    let Some(struct_size) = be_u32(dtb, 36).map(|v| v as usize) else {
        return false;
    };
    if total < HEADER_BYTES || total > dtb.len() {
        return false;
    }
    if struct_off < HEADER_BYTES || strings_off < HEADER_BYTES {
        return false;
    }
    let struct_end = match struct_off.checked_add(struct_size) {
        Some(v) => v,
        None => return false,
    };
    let strings_end = match strings_off.checked_add(strings_size) {
        Some(v) => v,
        None => return false,
    };
    struct_end <= total && strings_end <= total
}

/// Scans `image` for valid embedded or appended FDT blobs (`0xd00dfeed`).
pub fn find_all(image: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let mut offset = 0usize;
    while offset + HEADER_BYTES <= image.len() {
        if image[offset..offset + 4] == FDT_MAGIC {
            if let Some(total) = be_u32(image, offset + 4).map(|v| v as usize)
                && total >= HEADER_BYTES
                && let Some(end) = offset.checked_add(total)
                && end <= image.len()
            {
                let candidate = &image[offset..end];
                if validate_header(candidate) {
                    found.push(candidate);
                    offset = end.next_multiple_of(4);
                    continue;
                }
            }
        }
        offset += 4;
    }
    found
}

pub fn property<'a>(dtb: &'a [u8], wanted: &str) -> Option<&'a [u8]> {
    if !validate_header(dtb) {
        return None;
    }
    let total = be_u32(dtb, 4)? as usize;
    let struct_offset = be_u32(dtb, 8)? as usize;
    let strings_offset = be_u32(dtb, 12)? as usize;
    let dtb = &dtb[..total];

    let mut cursor = struct_offset;
    let mut depth = 0usize;
    loop {
        let token = be_u32(dtb, cursor)?;
        cursor += 4;
        match token {
            FDT_BEGIN_NODE => {
                depth += 1;
                let start = cursor;
                while *dtb.get(cursor)? != 0 {
                    cursor += 1;
                }
                cursor = start + (cursor - start + 1).next_multiple_of(4);
            }
            FDT_END_NODE => depth = depth.checked_sub(1)?,
            FDT_NOP => {}
            FDT_END => return None,
            FDT_PROP => {
                let length = be_u32(dtb, cursor)? as usize;
                let name_offset = be_u32(dtb, cursor + 4)? as usize;
                let value = cursor + 8;
                let value_end = value.checked_add(length)?;
                if value_end > dtb.len() {
                    return None;
                }
                if depth == 1 && property_name(dtb, strings_offset, name_offset)? == wanted {
                    return Some(&dtb[value..value_end]);
                }
                cursor = value.checked_add(length.next_multiple_of(4))?;
            }
            _ => return None,
        }
    }
}

fn property_name(dtb: &[u8], strings_offset: usize, name_offset: usize) -> Option<&str> {
    let start = strings_offset.checked_add(name_offset)?;
    let rest = dtb.get(start..)?;
    let end = rest.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&rest[..end]).ok()
}

fn first_string(value: &[u8]) -> Option<&str> {
    let end = value.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&value[..end]).ok()
}

pub fn model(dtb: &[u8]) -> Option<&str> {
    first_string(property(dtb, "model")?)
}

pub fn compatible(dtb: &[u8]) -> Option<Vec<&str>> {
    let value = property(dtb, "compatible")?;
    let mut entries = Vec::new();
    for part in value.split(|byte| *byte == 0) {
        if part.is_empty() {
            continue;
        }
        entries.push(std::str::from_utf8(part).ok()?);
    }
    if entries.is_empty() {
        return None;
    }
    Some(entries)
}


/// Lists the names of the immediate sub-nodes of the node at `path` (e.g. "/images").
pub fn subnode_names<'a>(dtb: &'a [u8], path: &str) -> Option<Vec<&'a str>> {
    if !validate_header(dtb) {
        return None;
    }
    let total = be_u32(dtb, 4)? as usize;
    let struct_offset = be_u32(dtb, 8)? as usize;
    let dtb = &dtb[..total];
    let want: Vec<&str> = path.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();

    let mut cursor = struct_offset;
    let mut path_stack: Vec<&str> = Vec::new();
    let mut names: Vec<&str> = Vec::new();
    loop {
        let token = be_u32(dtb, cursor)?;
        cursor += 4;
        match token {
            FDT_BEGIN_NODE => {
                let start = cursor;
                while *dtb.get(cursor)? != 0 {
                    cursor += 1;
                }
                let name = std::str::from_utf8(&dtb[start..cursor]).ok()?;
                cursor = start + (cursor - start + 1).next_multiple_of(4);
                path_stack.push(name);
                let depth = path_stack.len();
                // path_stack[0] is the root node's empty name; we want the nodes that are
                // immediate children of the node at `want` (e.g. /images -> its children).
                if depth == want.len() + 2 && path_stack[1..depth - 1] == want[..] {
                    names.push(name);
                }
            }
            FDT_END_NODE => {
                path_stack.pop()?;
            }
            FDT_NOP => {}
            FDT_END => return Some(names),
            FDT_PROP => {
                let length = be_u32(dtb, cursor)? as usize;
                cursor = cursor.checked_add(8)?;
                cursor = cursor.checked_add(length.next_multiple_of(4))?;
            }
            _ => return None,
        }
    }
}

/// True if the FDT is a FIT image that carries /images/uboot and /images/atf.
pub fn is_bootfs1_fit(dtb: &[u8]) -> bool {
    let Some(images) = subnode_names(dtb, "/images") else {
        return false;
    };
    images.contains(&"uboot") && images.contains(&"atf")
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;

    pub fn blob(model: &str, compatible: &[&str]) -> Vec<u8> {
        let mut strings = Vec::new();
        let model_name_offset = 0u32;
        strings.extend_from_slice(b"model\0");
        let compatible_name_offset = strings.len() as u32;
        strings.extend_from_slice(b"compatible\0");

        let mut structure = Vec::new();
        structure.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
        structure.extend_from_slice(&[0, 0, 0, 0]);

        let push = |structure: &mut Vec<u8>, name_offset: u32, value: &[u8]| {
            structure.extend_from_slice(&FDT_PROP.to_be_bytes());
            structure.extend_from_slice(&(value.len() as u32).to_be_bytes());
            structure.extend_from_slice(&name_offset.to_be_bytes());
            structure.extend_from_slice(value);
            while !structure.len().is_multiple_of(4) {
                structure.push(0);
            }
        };

        let mut model_value = model.as_bytes().to_vec();
        model_value.push(0);
        push(&mut structure, model_name_offset, &model_value);

        let mut compatible_value = Vec::new();
        for entry in compatible {
            compatible_value.extend_from_slice(entry.as_bytes());
            compatible_value.push(0);
        }
        push(&mut structure, compatible_name_offset, &compatible_value);

        structure.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        structure.extend_from_slice(&FDT_END.to_be_bytes());

        let mem_rsvmap = [0u8; 16];
        let struct_offset = HEADER_BYTES + mem_rsvmap.len();
        let strings_offset = struct_offset + structure.len();
        let total = strings_offset + strings.len();

        let mut dtb = Vec::with_capacity(total);
        dtb.extend_from_slice(&FDT_MAGIC);
        dtb.extend_from_slice(&(total as u32).to_be_bytes());
        dtb.extend_from_slice(&(struct_offset as u32).to_be_bytes());
        dtb.extend_from_slice(&(strings_offset as u32).to_be_bytes());
        dtb.extend_from_slice(&(HEADER_BYTES as u32).to_be_bytes());
        dtb.extend_from_slice(&17u32.to_be_bytes());
        dtb.extend_from_slice(&16u32.to_be_bytes());
        dtb.extend_from_slice(&0u32.to_be_bytes());
        dtb.extend_from_slice(&(strings.len() as u32).to_be_bytes());
        dtb.extend_from_slice(&(structure.len() as u32).to_be_bytes());
        dtb.extend_from_slice(&mem_rsvmap);
        dtb.extend_from_slice(&structure);
        dtb.extend_from_slice(&strings);
        dtb
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::blob;
    use super::*;

    #[test]
    fn finds_embedded_dtb_with_trailing_data() {
        let dtb = blob(
            "TEWA-1108V (Broadcom BCM68560_B1)",
            &["brcm,bcm96856", "brcm,bcm6856"],
        );
        let mut image = vec![0x00u8; 0x200];
        image[0x40..0x40 + dtb.len()].copy_from_slice(&dtb);
        let found = find_all(&image);
        assert_eq!(found.len(), 1);
        assert_eq!(model(found[0]), Some("TEWA-1108V (Broadcom BCM68560_B1)"));
        assert_eq!(
            compatible(found[0]),
            Some(vec!["brcm,bcm96856", "brcm,bcm6856"])
        );
    }

    #[test]
    fn rejects_corrupt_and_truncated_dtb() {
        let mut dtb = blob("TEWA-1108V", &["brcm,bcm96856"]);
        assert!(find_all(&dtb[..dtb.len() - 4]).is_empty());
        dtb[8..12].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        assert!(find_all(&dtb).is_empty());
    }
}
