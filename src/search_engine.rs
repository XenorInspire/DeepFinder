// Internal crates.
use crate::{
    cli::FindingConfig,
    error::{DeepFinderError, SystemError},
    export::export_findings_scheduler,
    system::{self, VirtualFile, build_virtual_files},
};

// External crates.
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::OsString,
    fs,
    mem::take,
    path::{Path, PathBuf},
    sync::Arc,
    thread::{self, JoinHandle, available_parallelism},
    vec::IntoIter,
};

#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct DuplicateFile {
    pub paths: HashSet<String>,
    pub name: String,
    pub checksums: Option<HashMap<String, String>>,
    pub size: u64,
}

#[derive(Eq, Hash, PartialEq)]
enum DuplicateKey<'a> {
    Name(&'a str),
    Checksums(Vec<&'a str>),
}

/// This function is the scheduler for the search engine.
///
/// # Arguments
///
/// * `config` - The FindingConfig struct with the user's configuration.
///
/// # Returns
///
/// The result of the search engine scheduler, DeepFinderError otherwise.
///
pub fn search_engine_scheduler(config: &FindingConfig) -> Result<(), DeepFinderError> {
    let file_paths: Vec<PathBuf> = search_files(
        Path::new(&config.search_path),
        config.include_hidden_files,
        config.follow_symlinks,
    )
    .map_err(DeepFinderError::SystemError)?;
    let mut virtual_files: Vec<VirtualFile> = build_virtual_files(&file_paths);
    drop(file_paths); // Drop the file_paths vector to free memory, as it's no longer needed.
    
    if let Some(hash_algorithms) = &config.hash {
        if !config.enable_search_by_name {
            retain_hash_candidates_by_size(&mut virtual_files);
        }
        hash_handler(hash_algorithms, &mut virtual_files)?;
    }

    let duplicates: Vec<DuplicateFile> = search_eventual_duplicates(&virtual_files, config);
    export_findings_scheduler(&duplicates, config)

}

/// This function is responsible for searching files in a directory.
///
/// The directory tree is walked iteratively with an explicit queue, so neither symlink
/// loops (e.g. `ln -s . loop`) nor extremely deep trees can overflow the stack.
/// By default, symlinks pointing to directories are never followed. When
/// `follow_symlinks_depth` is `Some(max)` (the `--follow-symlinks` argument),
/// symlinked directories are followed, but no deeper than `max` symlink traversals.
///
/// # Arguments
///
/// * `dir` - A path that holds the directory to search.
/// * `include_hidden_files` - A boolean that indicates if hidden files should be included in the search or not.
/// * `follow_symlinks_depth` - An optional maximum number of symlink traversals allowed when descending
///   into symlinked directories (`None` by default, meaning symlinks are never followed).
///
/// # Returns
///
/// A vector of paths (`PathBuf`) with the files found in the directory, SystemError otherwise.
/// Paths whose file name is not valid Unicode (e.g. Latin-1 or binary names) are kept as-is:
/// no scanned entry is ever dropped because of its encoding.
///
pub fn search_files(dir: &Path, include_hidden_files: bool, follow_symlinks_depth: Option<usize>) -> Result<Vec<PathBuf>, SystemError> {
    let mut files: Vec<PathBuf> = Vec::new();
    // Explicit queue of (path, symlink depth). push_front keeps a deterministic
    // depth-first traversal, close to the former recursive implementation.
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((dir.to_path_buf(), 0));

    while let Some((path, symlink_depth)) = queue.pop_front() {
        let read_dir =
            fs::read_dir(&path).map_err(|e| SystemError::UnableToReadDir(e.to_string()))?;

        // Sort entries by name to keep a deterministic traversal order.
        let mut entries: Vec<_> = read_dir.filter_map(|entry| entry.ok()).collect();
        entries.sort_by_key(|entry| entry.file_name());

        for entry in entries {
            // `file_type()` does NOT follow symlinks, which is what makes
            // symlink loops (e.g. `ln -s . loop`) harmless.
            let Ok(file_type) = entry.file_type() else { continue };
            let name: OsString = entry.file_name();
            if !include_hidden_files && name.to_string_lossy().starts_with('.') {
                continue;
            }

            let entry_path: PathBuf = entry.path();
            if file_type.is_symlink() {
                // Symlinked directories are only followed when the user opted in,
                // and the traversal is bounded by the requested depth.
                let is_followable_dir: bool = follow_symlinks_depth.is_some_and(|max| symlink_depth < max)
                    && entry_path.is_dir();
                if is_followable_dir {
                    queue.push_front((entry_path, symlink_depth + 1));
                } else if entry_path.is_file() {
                    files.push(entry_path);
                }
            } else if file_type.is_dir() {
                queue.push_front((entry_path, symlink_depth));
            } else if file_type.is_file() {
                files.push(entry_path);
            }
        }
    }

    Ok(files)
}

/// This function is responsible for scheduling the hashing of files and the different threads.
///
/// # Arguments
///
/// * `hash_algorithms` - The algorithms to use when hashing each file.
/// * `virtual_files` - The files to hash, updated in place with their checksums.
///
/// # Returns
///
/// A vector of strings with the files found in the directory, SystemError otherwise.
///
fn hash_handler(hash_algorithms: &[String], virtual_files: &mut Vec<VirtualFile>) -> Result<(), DeepFinderError> {
    if virtual_files.is_empty() {
        return Ok(());
    }

    let file_count: usize = virtual_files.len();
    let worker_count: usize = available_parallelism()
        .map_or(1, |n| n.get())
        .min(file_count);
    
    let chunk_size: usize = file_count.div_ceil(worker_count);
    let hash_algorithms: Arc<Vec<String>> = Arc::new(hash_algorithms.to_vec());
    let mut threads: Vec<JoinHandle<Vec<VirtualFile>>> = Vec::new();
    let mut files: IntoIter<VirtualFile> = take(virtual_files).into_iter();
    
    loop {
        let mut chunk_files: Vec<VirtualFile> = files.by_ref().take(chunk_size).collect();
        if chunk_files.is_empty() {
            break;
        }
        let hash_algorithms: Arc<Vec<String>> = Arc::clone(&hash_algorithms);
        threads.push(thread::spawn(move || {
            for file in &mut chunk_files {
                system::manage_hash(file, &hash_algorithms);
            }
            chunk_files
        }));
    }

    let mut updated_files: Vec<VirtualFile> = Vec::with_capacity(file_count);
    for thread in threads {
        updated_files.extend(
            thread
                .join()
                .map_err(|_| DeepFinderError::SystemError(SystemError::ThreadError))?,
        );
    }

    *virtual_files = updated_files;
    Ok(())
}

/// This function is responsible for filtering the virtual files by size, keeping only those with more than one occurrence.
/// It's been used especially when name-based search is disabled, to reduce the number of files to hash and compare.
///
/// # Arguments
///
/// * `virtual_files` - A mutable reference to the vector containing the virtual files.
///
fn retain_hash_candidates_by_size(virtual_files: &mut Vec<VirtualFile>) {
    let mut size_counts: HashMap<u64, usize> = HashMap::with_capacity(virtual_files.len());
    for file in virtual_files.iter() {
        *size_counts.entry(file.size).or_default() += 1;
    }
    virtual_files.retain(|file| size_counts.get(&file.size).is_some_and(|count| *count > 1));
}

/// This function is responsible for searching eventual duplicates in the virtual files.
///
/// # Arguments
///
/// * `virtual_files` - A slice of VirtualFile.
/// * `config` - A reference to the FindingConfig struct with the user's configuration.
///
/// # Returns
///
/// A vector of DuplicateFile containing the duplicates found.
///
fn search_eventual_duplicates(virtual_files: &[VirtualFile], config: &FindingConfig) -> Vec<DuplicateFile> {
    let mut map: HashMap<DuplicateKey<'_>, DuplicateFile> = HashMap::with_capacity(virtual_files.len());

    for file in virtual_files {
        let key = if config.enable_search_by_name {
            DuplicateKey::Name(&file.name)
        } else if let (Some(hash_algorithms), Some(checksums)) =
            (&config.hash, &file.checksums)
        {
            let Some(ordered_checksums) = hash_algorithms
                .iter()
                .map(|algorithm| checksums.get(algorithm).map(String::as_str))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            DuplicateKey::Checksums(ordered_checksums)
        } else {
            continue;
        };

        let entry: &mut DuplicateFile = map.entry(key).or_insert_with(|| DuplicateFile {
            paths: HashSet::new(),
            name: file.name.clone(),
            checksums: file.checksums.clone(),
            size: file.size,
        });

        entry.paths.insert(file.full_path.clone());
    }

    // Filter out entries with only one occurrence.
    map.retain(|_, v| v.paths.len() > 1);

    // Sort by name for a deterministic output order, so two runs over the same
    // tree produce diffable reports (HashMap iteration order is not stable).
    let mut duplicates: Vec<DuplicateFile> = map.into_values().collect();
    duplicates.sort_by(|a, b| {
        a.name.cmp(&b.name).then_with(|| {
            let mut ap: Vec<&String> = a.paths.iter().collect();
            let mut bp: Vec<&String> = b.paths.iter().collect();
            ap.sort();
            bp.sort();
            ap.cmp(&bp)
        })
    });
    duplicates
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use crate::cli::CliOutput;

    /// Creates a unique temporary directory for a test.
    fn make_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir: PathBuf = std::env::temp_dir().join(format!(
            "deepfinder_test_{tag}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("unable to create temp directory");
        dir
    }

    #[test]
    fn test_search_files_ignores_symlink_loops_by_default() {
        let root: PathBuf = make_temp_dir("loop");

        // A regular file that must be found.
        fs::write(root.join("file.txt"), b"content").expect("unable to write file");

        #[cfg(target_family = "unix")]
        std::os::unix::fs::symlink(".", root.join("loop")).expect("unable to create symlink");
        #[cfg(target_family = "windows")]
        let _ = std::os::windows::fs::symlink_dir(".", root.join("loop"));

        // By default (None), the symlink loop must be ignored: the search terminates
        // and finds exactly the single regular file.
        let files: Vec<PathBuf> = search_files(&root, false, None).expect("search failed");
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("file.txt"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_search_files_follows_symlinked_dirs_up_to_max_depth() {
        let root: PathBuf = make_temp_dir("follow");

        // root/link -> root/deep/file.txt
        fs::create_dir_all(root.join("deep")).expect("unable to create deep dir");
        fs::write(root.join("deep").join("file.txt"), b"content").expect("unable to write file");

        #[cfg(target_family = "unix")]
        std::os::unix::fs::symlink("deep", root.join("link")).expect("unable to create symlink");
        #[cfg(target_family = "windows")]
        let _ = std::os::windows::fs::symlink_dir("deep", root.join("link"));

        // Depth 0: the symlink is not followed, only the real file is found.
        let files: Vec<PathBuf> = search_files(&root, false, Some(0)).expect("search failed");
        assert_eq!(files.len(), 1);

        // Depth 1: the symlinked directory is followed once, the file is found twice
        // (once through the real path, once through the symlinked path).
        let files: Vec<PathBuf> = search_files(&root, false, Some(1)).expect("search failed");
        assert_eq!(files.len(), 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_search_files_bounded_depth_with_symlink_loop() {
        let root: PathBuf = make_temp_dir("bounded");
        fs::write(root.join("file.txt"), b"content").expect("unable to write file");

        #[cfg(target_family = "unix")]
        std::os::unix::fs::symlink(".", root.join("loop")).expect("unable to create symlink");
        #[cfg(target_family = "windows")]
        let _ = std::os::windows::fs::symlink_dir(".", root.join("loop"));

        // Even with follow-symlinks enabled, a loop cannot recurse infinitely:
        // the traversal is bounded by max depth and must terminate.
        let files: Vec<PathBuf> = search_files(&root, false, Some(100)).expect("search failed");

        // The loop is traversed a bounded number of times (a handful, never infinitely),
        // so file.txt is found at least twice (real path + symlink) but stays bounded.
        assert!(files.len() >= 2);
        assert!(files.len() <= 200);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_search_files_counts_symlink_to_file() {
        let root: PathBuf = make_temp_dir("filelink");
        fs::write(root.join("file.txt"), b"content").expect("unable to write file");

        #[cfg(target_family = "unix")]
        std::os::unix::fs::symlink("file.txt", root.join("filelink.txt")).expect("unable to create symlink");
        #[cfg(target_family = "windows")]
        let _ = std::os::windows::fs::symlink_file("file.txt", root.join("filelink.txt"));

        // A symlink pointing to a file is always counted as a file, even by default.
        let files: Vec<PathBuf> = search_files(&root, false, None).expect("search failed");
        assert_eq!(files.len(), 2);
        assert!(files.iter().any(|f| f.ends_with("file.txt")));
        assert!(files.iter().any(|f| f.ends_with("filelink.txt")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_search_files_deep_real_tree_no_stack_overflow() {
        let root: PathBuf = make_temp_dir("deeptree");

        // Build a real tree 200 levels deep: the iterative walk must not overflow the stack.
        let mut current = root.clone();
        for i in 0..200 {
            current = current.join(format!("d{i}"));
            fs::create_dir_all(&current).expect("unable to create deep dir");
        }
        fs::write(current.join("file.txt"), b"content").expect("unable to write file");

        let files = search_files(&root, false, None).expect("search failed");
        assert_eq!(files.len(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_search_files_keeps_non_utf8_names() {
        let root: PathBuf = make_temp_dir("nonutf8");

        // A regular file with a UTF-8 name.
        fs::write(root.join("file.txt"), b"content").expect("unable to write file");

        // A file whose name contains an invalid UTF-8 byte (0xff).
        #[cfg(target_family = "unix")]
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let mut non_utf8_name = root.as_os_str().as_bytes().to_vec();
        non_utf8_name.extend_from_slice(b"/latin\xff.bin");
        let non_utf8_path = std::path::PathBuf::from(std::ffi::OsString::from_vec(non_utf8_name));
        fs::write(&non_utf8_path, b"content").expect("unable to write file");

        let files = search_files(&root, false, None).expect("search failed");
        // Both files must be present: nothing is dropped because of its encoding.
        assert_eq!(files.len(), 2);
        assert!(files.iter().any(|f| f == &non_utf8_path));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_search_eventual_duplicates_by_name() {
        let files: Vec<VirtualFile> = vec![
            VirtualFile {
                name: "file1.txt".to_string(),
                full_path: "/tmp/file1.txt".to_string(),
                size: 123,
                checksums: None,
            },
            VirtualFile {
                name: "file1.txt".to_string(),
                full_path: "/tmp/copy_file1.txt".to_string(),
                size: 123,
                checksums: None,
            },
            VirtualFile {
                name: "file2.txt".to_string(),
                full_path: "/tmp/file2.txt".to_string(),
                size: 456,
                checksums: None,
            },
        ];

        let config: FindingConfig = FindingConfig {
            search_path: "/tmp".to_string(),
            enable_search_by_name: true,
            include_hidden_files: false,
            include_hashes_in_output: false,
            follow_symlinks: None,
            hash: None,
            output: CliOutput::Standard,
        };

        let duplicates: Vec<DuplicateFile> = search_eventual_duplicates(&files, &config);
        assert_eq!(duplicates.len(), 1);
        
        let duplicate: &DuplicateFile = &duplicates[0];
        assert_eq!(duplicate.name, "file1.txt");
        assert_eq!(duplicate.paths.len(), 2);
        assert!(duplicate.paths.contains("/tmp/file1.txt"));
        assert!(duplicate.paths.contains("/tmp/copy_file1.txt"));
    }

    #[test]
    fn test_search_eventual_duplicates_by_checksum() {
        let mut files: Vec<VirtualFile> = Vec::new();
        let mut checksums: HashMap<String, String> = HashMap::new();
        checksums.insert("md5".to_string(), "abc123".to_string());
        checksums.insert("sha256".to_string(), "def456".to_string());

        files.push(VirtualFile {
            name: "fileA.txt".to_string(),
            full_path: "/tmp/fileA.txt".to_string(),
            size: 100,
            checksums: Some(checksums.clone()),
        });
        let mut reordered_checksums: HashMap<String, String> = HashMap::new();
        reordered_checksums.insert("sha256".to_string(), "def456".to_string());
        reordered_checksums.insert("md5".to_string(), "abc123".to_string());
        files.push(VirtualFile {
            name: "fileB.txt".to_string(),
            full_path: "/tmp/fileB.txt".to_string(),
            size: 100,
            checksums: Some(reordered_checksums),
        });

        let config: FindingConfig = FindingConfig {
            search_path: "/tmp".to_string(),
            enable_search_by_name: false,
            include_hidden_files: false,
            include_hashes_in_output: false,
            follow_symlinks: None,
            hash: Some(vec!["md5".to_string(), "sha256".to_string()]),
            output: CliOutput::Standard,
        };

        let duplicates: Vec<DuplicateFile> = search_eventual_duplicates(&files, &config);
        assert_eq!(duplicates.len(), 1);
        
        let duplicate: &DuplicateFile = &duplicates[0];
        assert_eq!(duplicate.paths.len(), 2);
        assert!(duplicate.paths.contains("/tmp/fileA.txt"));
        assert!(duplicate.paths.contains("/tmp/fileB.txt"));
    }

    #[test]
    fn test_retain_hash_candidates_by_size() {
        let mut files: Vec<VirtualFile> = vec![
            VirtualFile {
                name: "unique.txt".to_string(),
                full_path: "/tmp/unique.txt".to_string(),
                size: 1,
                checksums: None,
            },
            VirtualFile {
                name: "first.txt".to_string(),
                full_path: "/tmp/first.txt".to_string(),
                size: 2,
                checksums: None,
            },
            VirtualFile {
                name: "second.txt".to_string(),
                full_path: "/tmp/second.txt".to_string(),
                size: 2,
                checksums: None,
            },
        ];

        retain_hash_candidates_by_size(&mut files);

        assert_eq!(files.len(), 2);
        assert!(files.iter().all(|file| file.size == 2));
    }
}