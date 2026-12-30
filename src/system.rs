// Internal crates.
use crate::error::SystemError;

// External crates.
use blake2::{Blake2b512, Blake2s256};
use digest::Digest;
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufReader, Read},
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
/// It computes the checksum of the file for each hash algorithm provided and stores
/// it in the file's checksum map.
///
/// # Arguments
///
/// * `file` - The virtual file to hash, updated in place with its checksums.
/// * `hash_algorithms` - The hash algorithms to use when hashing the file.
///
pub fn manage_hash(file: &mut VirtualFile, hash_algorithms: &[String]) {
    for hash_algorithm in hash_algorithms {
        if let Some(checksum) = hash_file(&file.full_path, hash_algorithm) {
            file.update_checksum(hash_algorithm, checksum);
        }
    }
}

/// This function is responsible for dispatching the hashing to the proper algorithm.
/// It returns the checksum of the file, using the hash algorithm provided.
///
/// # Arguments
///
/// * `path` - The path of the file to hash.
/// * `hash_algorithm` - The name of the hash algorithm to use.
///
/// # Returns
///
/// The checksum of the file as a hexadecimal string, or None if the file cannot be read
/// or the hash algorithm is not supported.
///
fn hash_file(path: &str, hash_algorithm: &str) -> Option<String> {
    let input: File = File::open(path).ok()?;
    let mut reader: BufReader<File> = BufReader::new(input);

    match hash_algorithm {
        "md5" => Some(hash_with_digest(Md5::new(), &mut reader)),
        "sha1" => Some(hash_with_digest(Sha1::new(), &mut reader)),
        "sha224" => Some(hash_with_digest(Sha224::new(), &mut reader)),
        "sha256" => Some(hash_with_digest(Sha256::new(), &mut reader)),
        "sha384" => Some(hash_with_digest(Sha384::new(), &mut reader)),
        "sha512" => Some(hash_with_digest(Sha512::new(), &mut reader)),
        "sha3-224" => Some(hash_with_digest(Sha3_224::new(), &mut reader)),
        "sha3-256" => Some(hash_with_digest(Sha3_256::new(), &mut reader)),
        "sha3-384" => Some(hash_with_digest(Sha3_384::new(), &mut reader)),
        "sha3-512" => Some(hash_with_digest(Sha3_512::new(), &mut reader)),
        "blake2b-512" => Some(hash_with_digest(Blake2b512::new(), &mut reader)),
        "blake2s-256" => Some(hash_with_digest(Blake2s256::new(), &mut reader)),
        "whirlpool" => Some(hash_with_digest(Whirlpool::new(), &mut reader)),
        _ => None,
    }
}

/// This function is responsible for calculating the file hash with a specified algorithm.
/// It is generic over the hasher type, so each call site monomorphizes it to a single
/// concrete algorithm (this is what lets the dispatch match in `hash_file` compile).
///
/// # Arguments
///
/// * `hasher` - The hasher to use, it must implement the Digest trait.
/// * `reader` - The reader positioned at the beginning of the file to hash.
///
/// # Returns
///
/// The file hash as a hexadecimal string.
///
fn hash_with_digest<D: Digest>(mut hasher: D, reader: &mut BufReader<File>) -> String {
    let mut buffer: [u8; 1024] = [0; 1024];
    while let Ok(count) = reader.read(&mut buffer) {
        if count == 0 {
            break;
        }
        
        hasher.update(&buffer[..count]);
    }

    hex::encode(hasher.finalize())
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
}
