// Internal crates.
use crate::error::SystemError;

// External crates.
use blake2::{Blake2b512, Blake2s256};
use digest::{Digest, DynDigest};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};
use whirlpool::Whirlpool;

#[cfg(target_family = "unix")]
use std::os::unix::fs::MetadataExt;

#[cfg(target_family = "windows")]
use std::os::windows::fs::MetadataExt;

/// This struct represents a virtual file on the system.
/// It permits the program to store the file's name, size, full path and checksum properly.
/// Names and paths go through a lossy conversion when crossing the OS string boundary:
/// non-UTF-8 names are kept (with U+FFFD replacement characters) instead of being dropped.
///
#[derive(Debug, Clone)]
pub struct VirtualFile {
    pub name: String,
    pub size: u64,
    pub full_path: String,
    pub checksums: Option<HashMap<String, String>>,
}

impl VirtualFile {
    /// This function is responsible for updating the checksum of the file.
    /// It creates a HashMap if it doesn't exist and adds the hash and checksum to it.
    ///
    /// # Arguments
    ///
    /// * `hash` - A string slice that holds the hash algorithm used.
    /// * `checksum` - A string that holds the checksum of the file.
    ///
    pub fn update_checksum(&mut self, hash: &str, checksum: String) {
        if let Some(ref mut map) = self.checksums {
            map.insert(hash.to_string(), checksum);
        } else {
            let mut map: HashMap<String, String> = HashMap::new();
            map.insert(hash.to_string(), checksum);
            self.checksums = Some(map);
        }
    }
}

/// This function is responsible for checking a path/filename.
///
/// # Arguments
///
/// * `path` - A string slice that holds the path/filename to check.
///
/// # Returns
///
/// Ok(String) if the path/filename is valid, containing the full path, SystemError otherwise.
/// Non-UTF-8 file names are accepted (they are lossily converted for the invalid-character check).
///
pub fn is_valid_file_path(path: &str) -> Result<String, SystemError> {
    let filename: String = match Path::new(path).file_name() {
        Some(f) => f.to_string_lossy().into_owned(),
        None => return Err(SystemError::InvalidPath(path.to_string())),
    };

    let invalid_chars: &[char] = get_invalid_chars();
    if filename.chars().any(|c| invalid_chars.contains(&c)) {
        return Err(SystemError::InvalidFilename(filename));
    }

    let full_path: String = build_full_path(path)?;

    #[cfg(target_family = "windows")]
    if full_path.len() > 260 {
        return Err(SystemError::PathTooLong(path.to_string()));
    }

    if !check_if_parent_folder_exists(&full_path) {
        return Err(SystemError::ParentFolderDoesntExist(path.to_string()));
    }
    Ok(full_path)
}

/// This function is responsible for checking if the parent folder exists from a given file path.
///
/// # Arguments
///
/// * `file_path` - A string slice that holds the file path.
///
/// # Returns
///
/// True if the parent folder exists, false otherwise.
///
pub fn check_if_parent_folder_exists(file_path: &str) -> bool {
    Path::new(file_path).parent().is_some_and(Path::exists)
}

/// This function is responsible for checking a folder path.
/// This function is used to check the directory where the duplicate files are supposed to be saved.
///
/// # Arguments
///
/// * `path` - A string slice that holds the path to check.
///
/// # Returns
///
/// Ok(String) if the path is valid, containing the full path, SystemError otherwise.
///
pub fn is_valid_folder_path(path: &str) -> Result<String, SystemError> {
    let full_path: String = build_full_path(path)?;
    if !Path::new(&full_path).exists() {
        return Err(SystemError::InvalidFolder(full_path));
    }

    Ok(full_path)
}

/// This function is responsible for managing file hashing.
/// It computes the checksums of the file for ALL requested algorithms in a SINGLE pass over the file content.
///
/// # Arguments
///
/// * `file` - The virtual file to hash, updated in place with its checksums.
/// * `hash_algorithms` - The hash algorithms to use when hashing the file.
///
pub fn manage_hash(file: &mut VirtualFile, hash_algorithms: &[String]) {
    let mut input: File = match File::open(&file.full_path) {
        Ok(input) => input,
        Err(_) => return, // The file cannot be read (permissions, deleted, ...): skip it.
    };

    let mut digests: Vec<Box<dyn DynDigest>> = Vec::with_capacity(hash_algorithms.len());
    for algorithm in hash_algorithms {
        match algorithm.as_str() {
            "md5" => digests.push(Box::new(Md5::new())),
            "sha1" => digests.push(Box::new(Sha1::new())),
            "sha224" => digests.push(Box::new(Sha224::new())),
            "sha256" => digests.push(Box::new(Sha256::new())),
            "sha384" => digests.push(Box::new(Sha384::new())),
            "sha512" => digests.push(Box::new(Sha512::new())),
            "sha3-224" => digests.push(Box::new(Sha3_224::new())),
            "sha3-256" => digests.push(Box::new(Sha3_256::new())),
            "sha3-384" => digests.push(Box::new(Sha3_384::new())),
            "sha3-512" => digests.push(Box::new(Sha3_512::new())),
            "blake2b-512" => digests.push(Box::new(Blake2b512::new())),
            "blake2s-256" => digests.push(Box::new(Blake2s256::new())),
            "whirlpool" => digests.push(Box::new(Whirlpool::new())),
            // Unsupported algorithm name: no hasher is created for it.
            _ => {}
        }
    }

    if digests.is_empty() {
        return;
    }

    // Single pass: read the file once, feed every hasher with the same chunk.
    let mut buffer: [u8; 8192] = [0; 8192];
    loop {
        match input.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                for hasher in digests.iter_mut() {
                    hasher.update(&buffer[..count]);
                }
            }
        }
    }

    // Finalize each hasher into its own output buffer (sized from output_size()).
    let mut outputs: Vec<Vec<u8>> = Vec::with_capacity(digests.len());
    for hasher in digests.iter_mut() {
        let mut out: Vec<u8> = vec![0; hasher.output_size()];
        hasher.finalize_into_reset(&mut out).expect("output buffer is sized to output_size()");
        outputs.push(out);
    }

    for (algorithm, output) in hash_algorithms.iter().zip(outputs) {
        let checksum: String = hex::encode(output);
        file.update_checksum(algorithm, checksum);
    }
}

/// This function sends the invalid chars for windows platforms.
///
/// # Returns
///
/// '<', '>', ':', '"', '/', '\\', '|', '?', '*', '+', ',', ';', '=', '@', '\0', '\r', '\n' chars.
///
#[cfg(target_family = "windows")]
const fn get_invalid_chars() -> &'static [char] {
    &['<', '>', ':', '"', '/', '\\', '|', '?', '*', '+', ',', ';', '=', '@', '\0', '\r', '\n',]
}

/// This function sends the invalid chars for unix platforms.
///
/// # Returns
///
/// '/', '\0', '\r', '\n' chars.
///
#[cfg(target_family = "unix")]
const fn get_invalid_chars() -> &'static [char] {
    &['/', '\0', '\r', '\n']
}

/// This function is reponsible for building the entire path of a file/folder.
///
/// # Arguments
///
/// * `path` - A string slice that holds the path to build.
///
/// # Returns
///
/// A string containing the full path. SystemError if the path is invalid or it can't get the current directory.
///
fn build_full_path(path: &str) -> Result<String, SystemError> {
    let full_path: String = if Path::new(path).is_absolute() {
        path.to_string()
    } else {
        let current_dir: PathBuf = std::env::current_dir().map_err(|e| SystemError::UnableToGetCurrentDir(e.to_string()))?;
        let final_dir: String = current_dir.to_string_lossy().into_owned();
        final_dir + "/" + path.trim_start_matches("./")
    };

    Ok(full_path)
}

/// This function is responsible for building virtual files from a list of file paths.
///
/// # Arguments
///
/// * `file_paths` - A slice of file paths (OS strings).
///
/// # Returns
///
/// A vector of VirtualFile structs, one per path: non-UTF-8 names are kept via a lossy
/// conversion, so no scanned file is ever silently dropped. Empty if no paths are provided.
///
pub fn build_virtual_files(file_paths: &[PathBuf]) -> Vec<VirtualFile> {
    let mut virtual_files: Vec<VirtualFile> = Vec::with_capacity(file_paths.len());
    for path in file_paths {
        let path_str: String = path.to_string_lossy().into_owned();
        let file: VirtualFile = VirtualFile {
            name: Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path_str.clone()),
            size: get_file_size(&path_str),
            full_path: path_str,
            checksums: None,
        };
        virtual_files.push(file);
    }
    virtual_files
}

/// This function is responsible for getting the size of a file.
/// It uses the metadata from the file to get the size in bytes.
///
/// # Arguments
///
/// * `file_path` - A string slice that holds the file path.
///
/// # Returns
///
/// The size of the file in bytes. 0 if the file doesn't exist or can't get the metadata.
///
fn get_file_size(file_path: &str) -> u64 {
    let Ok(metadata) = fs::metadata(file_path) else { return 0 };

    #[cfg(target_family = "windows")]
    return metadata.file_size();

    #[cfg(target_family = "unix")]
    return metadata.size();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, path::PathBuf};

    #[test]
    fn test_is_valid_file_path() {
        let relative_path: &str = "./test.txt";
        let invalid_path: &str = "test.txt\0";

        #[cfg(target_family = "windows")]
        let absolute_path: &str = "C:/Users/test.txt";

        #[cfg(target_family = "unix")]
        let absolute_path: &str = "/home/test.txt";

        assert!(is_valid_file_path(relative_path).is_ok());
        assert!(is_valid_file_path(absolute_path).is_ok());
        assert!(is_valid_file_path(invalid_path).is_err());
    }

    #[test]
    fn test_is_valid_folder() {
        let relative_folder_path: &str = "./";
        let invalid_folder_path: &str = "./test1/test2/";

        #[cfg(target_family = "windows")]
        let absolute_folder_path: &str = "C:/Users/";

        #[cfg(target_family = "unix")]
        let absolute_folder_path: &str = "/home/";

        assert!(is_valid_folder_path(relative_folder_path).is_ok());
        assert!(is_valid_folder_path(absolute_folder_path).is_ok());
        assert!(is_valid_folder_path(invalid_folder_path).is_err());
    }

    #[test]
    fn test_check_if_folder_exists() {
        let valid_relative_file_path: &str = "./test.txt";
        let invalid_file_path: &str = "./test/test.txt";

        #[cfg(target_family = "windows")]
        let valid_absolute_file_path: &str = "C:/Users/test.txt";

        #[cfg(target_family = "unix")]
        let valid_absolute_file_path: &str = "/home/test.txt";

        assert!(check_if_parent_folder_exists(valid_relative_file_path));
        assert!(!check_if_parent_folder_exists(invalid_file_path));
        assert!(check_if_parent_folder_exists(valid_absolute_file_path));
    }

    #[test]
    fn test_build_full_path() {
        let binding: PathBuf = env::current_dir().unwrap();
        let current_path: &str = binding.to_str().unwrap();

        assert_eq!(build_full_path("./"), Ok(current_path.to_string() + "/"));
        assert_eq!(build_full_path("./test.txt"), Ok(current_path.to_string() + "/test.txt"));
    }

    #[test]
    fn test_build_virtual_files() {
        let file_paths: Vec<PathBuf> = vec![
            PathBuf::from("/test1/test1.txt"),
            PathBuf::from("/test2/test2.txt"),
        ];
        let virtual_files: Vec<VirtualFile> = build_virtual_files(&file_paths);

        assert_eq!(virtual_files.len(), 2);
        assert_eq!(virtual_files[0].name, "test1.txt");
        assert_eq!(virtual_files[1].name, "test2.txt");
        assert_eq!(virtual_files[0].checksums, None);
        assert_eq!(virtual_files[1].checksums, None);
        assert_eq!(virtual_files[0].size, 0);
        assert_eq!(virtual_files[1].size, 0);
        assert_eq!(virtual_files[0].full_path, "/test1/test1.txt");
        assert_eq!(virtual_files[1].full_path, "/test2/test2.txt");
    }

    #[test]
    fn test_build_virtual_files_keeps_non_utf8_names() {
        /// Non-UTF-8 file names must NOT be dropped: they are kept through a lossy
        /// conversion (U+FFFD replacement characters), so no file is silently skipped.
        #[cfg(target_family = "unix")]
        use std::os::unix::ffi::OsStringExt;

        // 0xff is not valid UTF-8 on its own; OsString holds the raw bytes on Unix.
        let mut name_bytes: Vec<u8> = b"/latin".to_vec();
        name_bytes.push(0xff);
        let non_utf8_path = PathBuf::from(std::ffi::OsString::from_vec(name_bytes));
        let virtual_files: Vec<VirtualFile> = build_virtual_files(std::slice::from_ref(&non_utf8_path));

        assert_eq!(virtual_files.len(), 1);
        assert!(virtual_files[0].name.contains('\u{fffd}'));
        assert_eq!(virtual_files[0].full_path, non_utf8_path.to_string_lossy());
    }

    #[test]
    fn test_manage_hash_single_pass_matches_known_checksums() {
        // The single-pass multi-hasher must produce the same checksums as the
        // reference implementation of each algorithm for the same content.
        let root: PathBuf = std::env::temp_dir().join(format!("deepfinder_test_multihash_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("unable to create temp directory");
        fs::write(root.join("content.bin"), b"The quick brown fox jumps over the lazy dog").expect("unable to write");

        let mut file = VirtualFile {
            name: "content.bin".to_string(),
            size: 43,
            full_path: root.join("content.bin").to_string_lossy().into_owned(),
            checksums: None,
        };

        manage_hash(&mut file, &["md5".to_string(), "sha256".to_string(), "sha3-256".to_string()]);

        let checksums: HashMap<String, String> = file.checksums.expect("checksums should be set");
        // Reference values: md5 and sha256 of "The quick brown fox jumps over the lazy dog"
        // (verified against coreutils md5sum/sha256sum).
        assert_eq!(checksums.get("md5").map(String::as_str), Some("9e107d9d372bb6826bd81d3542a419d6"));
        assert_eq!(checksums.get("sha256").map(String::as_str), Some("d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"));
        assert_eq!(checksums.len(), 3, "every requested algorithm must produce a checksum");
        assert!(checksums.contains_key("sha3-256"), "sha3-256 must be computed too");

        // Unsupported algorithm names must be ignored gracefully.
        let mut file2 = VirtualFile {
            name: "content.bin".to_string(),
            size: 43,
            full_path: root.join("content.bin").to_string_lossy().into_owned(),
            checksums: None,
        };
        manage_hash(&mut file2, &["not-a-real-algo".to_string()]);
        assert!(file2.checksums.is_none());

        let _ = fs::remove_dir_all(&root);
    }
}
