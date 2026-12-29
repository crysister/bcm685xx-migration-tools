// SPDX-License-Identifier: GPL-2.0-or-later

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

use crate::hash::Sha256;

#[derive(Debug, Clone)]
pub struct Partition {
    pub index: u32,
    pub name: String,
    pub size: u64,
    pub erase_size: u64,
    pub offset: Option<u64>,
    pub flags: Option<u32>,
    pub mtd_type: Option<String>,
    pub path: PathBuf,
}

impl Partition {
    pub fn writeable(&self) -> bool {
        self.flags.is_some_and(|flags| flags & MTD_WRITEABLE != 0)
    }

    /// Stock Linux 4.19 exposes UBI volumes as gluebi MTDs with `/sys/class/mtd/mtdN/type == "ubi"`.
    pub fn is_gluebi(&self) -> bool {
        self.mtd_type.as_deref() == Some("ubi")
    }
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct MtdInfoUser {
    type_: u8,
    _padding: [u8; 3],
    flags: u32,
    size: u32,
    erase_size: u32,
    write_size: u32,
    oob_size: u32,
    _padding2: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct EraseInfoUser {
    start: u32,
    length: u32,
}

#[derive(Debug)]
pub struct MtdDevice {
    pub partition: Partition,
    device: File,
    pub write_size: u64,
    pub erase_size: u64,
    pub mtd_type: u8,
}

const IOC_NRBITS: u64 = 8;
const IOC_TYPEBITS: u64 = 8;
const IOC_SIZEBITS: u64 = 14;
const IOC_NRSHIFT: u64 = 0;
const IOC_TYPESHIFT: u64 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u64 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u64 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_WRITE: u64 = 1;
const IOC_READ: u64 = 2;

const MEMGETINFO: u64 = 1;
const MEMERASE: u64 = 2;
const MEMGETBADBLOCK: u64 = 11;

pub const MTD_WRITEABLE: u32 = 0x400;

const MTD_NANDFLASH: u8 = 4;
const MTD_MLCNANDFLASH: u8 = 8;

fn ioctl_number(direction: u64, command: u64, size: usize) -> libc::Ioctl {
    ((direction << IOC_DIRSHIFT)
        | ((b'M' as u64) << IOC_TYPESHIFT)
        | (command << IOC_NRSHIFT)
        | ((size as u64) << IOC_SIZESHIFT)) as libc::Ioctl
}

fn parse_number(text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

fn read_sysfs_string(index: u32, file: &str) -> Option<String> {
    let path = format!("/sys/class/mtd/mtd{index}/{file}");
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn read_partition_offset(index: u32) -> Option<u64> {
    read_sysfs_string(index, "offset")
        .and_then(|value| parse_number(&value))
        .or_else(|| (index == 0).then_some(0))
}

fn read_partition_flags(index: u32) -> Option<u32> {
    read_sysfs_string(index, "flags")
        .and_then(|value| parse_number(&value))
        .map(|flags| flags as u32)
}

pub fn discover_partitions() -> io::Result<Vec<Partition>> {
    let proc_mtd = fs::read_to_string("/proc/mtd")?;
    let mut partitions = Vec::new();

    for line in proc_mtd.lines().skip(1) {
        let Some((device, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(index) = device.strip_prefix("mtd").and_then(|v| v.parse().ok()) else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let Some(size) = fields.next().and_then(|v| u64::from_str_radix(v, 16).ok()) else {
            continue;
        };
        let Some(erase_size) = fields.next().and_then(|v| u64::from_str_radix(v, 16).ok()) else {
            continue;
        };
        let name = fields
            .collect::<Vec<_>>()
            .join(" ")
            .trim_matches('"')
            .to_string();
        partitions.push(Partition {
            index,
            name,
            size,
            erase_size,
            offset: read_partition_offset(index),
            flags: read_partition_flags(index),
            mtd_type: read_sysfs_string(index, "type"),
            path: PathBuf::from(format!("/dev/mtd{index}")),
        });
    }

    partitions.sort_by_key(|partition| partition.index);
    Ok(partitions)
}

pub fn physical_partitions(partitions: &[Partition]) -> Vec<Partition> {
    partitions
        .iter()
        .filter(|partition| !partition.is_gluebi())
        .cloned()
        .collect()
}

pub fn find_named_physical(partitions: &[Partition], target_name: &str) -> Result<Partition, String> {
    let mut matches = partitions
        .iter()
        .filter(|partition| !partition.is_gluebi() && partition.name == target_name)
        .cloned();
    let Some(partition) = matches.next() else {
        let names = partitions
            .iter()
            .filter(|p| !p.is_gluebi())
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "No physical MTD partition is named \"{target_name}\"; found: {names}"
        ));
    };
    if matches.next().is_some() {
        return Err(format!(
            "More than one physical MTD partition is named \"{target_name}\""
        ));
    }
    Ok(partition)
}

pub fn find_loader_partition(partitions: &[Partition]) -> Result<Partition, String> {
    find_named_physical(partitions, "loader")
}

pub fn sha256_file(path: &PathBuf, length: u64) -> io::Result<String> {
    let file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    while done < length {
        let want = (length - done).min(buf.len() as u64) as usize;
        let count = file.read_at(&mut buf[..want], done)?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "device read ended early",
            ));
        }
        hasher.update(&buf[..count]);
        done += count as u64;
    }
    Ok(crate::hash::hex_lower(&hasher.finalize()))
}

impl MtdDevice {
    fn open_with_mode(partition: Partition, writable: bool) -> io::Result<Self> {
        let device = OpenOptions::new()
            .read(true)
            .write(writable)
            .open(&partition.path)?;
        let lock_flags = if writable {
            libc::LOCK_EX | libc::LOCK_NB
        } else {
            libc::LOCK_SH | libc::LOCK_NB
        };
        if unsafe { libc::flock(device.as_raw_fd(), lock_flags) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut info = MtdInfoUser::default();
        let request = ioctl_number(IOC_READ, MEMGETINFO, std::mem::size_of::<MtdInfoUser>());
        if unsafe { libc::ioctl(device.as_raw_fd(), request, &mut info) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if info.erase_size == 0 || info.write_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MTD reported invalid page or eraseblock geometry",
            ));
        }
        Ok(Self {
            partition,
            device,
            write_size: u64::from(info.write_size),
            erase_size: u64::from(info.erase_size),
            mtd_type: info.type_,
        })
    }

    pub fn open(partition: Partition) -> io::Result<Self> {
        Self::open_with_mode(partition, true)
    }

    pub fn open_readonly(partition: Partition) -> io::Result<Self> {
        Self::open_with_mode(partition, false)
    }

    pub fn is_nand(&self) -> bool {
        self.mtd_type == MTD_NANDFLASH || self.mtd_type == MTD_MLCNANDFLASH
    }

    pub fn read_exact_at(&self, offset: u64, data: &mut [u8]) -> io::Result<()> {
        let mut done = 0;
        while done < data.len() {
            let count = self
                .device
                .read_at(&mut data[done..], offset + done as u64)?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "MTD read ended early",
                ));
            }
            done += count;
        }
        Ok(())
    }

    fn write_all_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut done = 0;
        while done < data.len() {
            let count = self.device.write_at(&data[done..], offset + done as u64)?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "MTD write returned zero bytes",
                ));
            }
            done += count;
        }
        Ok(())
    }

    pub fn is_bad(&self, offset: u64) -> io::Result<bool> {
        let mut offset = offset as libc::loff_t;
        let request = ioctl_number(
            IOC_WRITE,
            MEMGETBADBLOCK,
            std::mem::size_of::<libc::loff_t>(),
        );
        let result = unsafe { libc::ioctl(self.device.as_raw_fd(), request, &mut offset) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result == 1)
        }
    }

    /// Erase every eraseblock of the partition (used to turn the old
    /// ipg / raw factory regions into 0xFF so UBI can grow over them).
    pub fn erase_all(&self, progress: &mut dyn FnMut(u64, u64)) -> io::Result<()> {
        let size = self.partition.size;
        let eb = self.erase_size;
        let mut off = 0u64;
        while off < size {
            if self.is_bad(off)? {
                off += eb;
                progress(off.min(size), size);
                continue;
            }
            self.erase(off)?;
            off += eb;
            progress(off.min(size), size);
        }
        Ok(())
    }

    pub fn check_eraseblock_good(&self, offset: u64) -> Result<(), String> {
        match self.is_bad(offset) {
            Ok(false) => Ok(()),
            Ok(true) => Err(format!(
                "Eraseblock at 0x{offset:x} is marked bad; refusing to write fixed loader offset"
            )),
            Err(error) => Err(format!(
                "Reading the bad-block marker at 0x{offset:x} failed: {error}"
            )),
        }
    }

    fn erase(&self, offset: u64) -> io::Result<()> {
        let start = u32::try_from(offset).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Offset exceeds MEMERASE range")
        })?;
        let length = u32::try_from(self.erase_size).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Eraseblock exceeds MEMERASE range",
            )
        })?;
        let mut request = EraseInfoUser { start, length };
        let command = ioctl_number(IOC_WRITE, MEMERASE, std::mem::size_of::<EraseInfoUser>());
        if unsafe { libc::ioctl(self.device.as_raw_fd(), command, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn write_eraseblock(&self, offset: u64, expected: &[u8]) -> io::Result<()> {
        if expected.len() as u64 != self.erase_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Write length does not match the eraseblock size",
            ));
        }
        self.erase(offset).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("Erase at offset 0x{offset:x} failed: {error}"),
            )
        })?;
        self.write_all_at(offset, expected).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("Write at offset 0x{offset:x} failed: {error}"),
            )
        })?;

        let mut actual = vec![0u8; expected.len()];
        self.read_exact_at(offset, &mut actual).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("Readback at offset 0x{offset:x} failed: {error}"),
            )
        })?;
        if actual != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Readback at offset 0x{offset:x} differs from the written data"),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_expected_mtd_ioctl_numbers() {
        assert_eq!(ioctl_number(IOC_READ, MEMGETINFO, 32), 0x8020_4d01);
        assert_eq!(ioctl_number(IOC_WRITE, MEMERASE, 8), 0x4008_4d02);
        assert_eq!(ioctl_number(IOC_WRITE, MEMGETBADBLOCK, 8), 0x4008_4d0b);
    }

    #[test]
    fn distinguishes_gluebi_from_physical_mtds() {
        let make = |index: u32, name: &str, mtd_type: Option<&str>| Partition {
            index,
            name: name.to_string(),
            size: 0x20_0000,
            erase_size: 0x2_0000,
            offset: Some(0),
            flags: Some(MTD_WRITEABLE),
            mtd_type: mtd_type.map(ToString::to_string),
            path: PathBuf::from(format!("/dev/mtd{index}")),
        };
        let list = vec![
            make(0, "wholeflash", Some("nand")),
            make(1, "loader", Some("nand")),
            make(2, "image", Some("nand")),
            make(3, "rootfs2", Some("ubi")),
        ];
        let physical = physical_partitions(&list);
        assert_eq!(physical.len(), 3);
        assert!(!list[1].is_gluebi());
        assert!(list[3].is_gluebi());
        assert_eq!(find_loader_partition(&list).unwrap().index, 1);
    }
}
