// Internal crates.
use crate::{
    cli::{CliOutput, FindingConfig},
    error::{DeepFinderError, SystemError},
    search_engine::DuplicateFile,
};

// External crates.
use csv::WriterBuilder;
use serde::Serialize;
use std::fs;

/// This struct is used to serialize (except for CSV format) the DuplicateFile struct without checkums.
/// The "checksums" fields is None if `include_hashes` is false or if there isn't any checksum.
///
/// `paths` and `checksums` are emitted as sorted arrays (not hash-map objects) so that
/// the serialized output is byte-for-byte deterministic across runs: HashSet/HashMap
/// iteration order is not stable, which made two runs over the same tree produce
/// different reports.
///
#[derive(Serialize)]
struct DuplicateFileSerialized<'a> {
    pub index: usize,
    pub paths: Vec<&'a str>,
    pub name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksums: Option<Vec<(&'a str, &'a str)>>,
    pub size: u64,
}

/// This function is the scheduler for exporting findings.
///
/// # Arguments
///
/// * `duplicates` - Array of DuplicateFile containing the findings.
/// * `config` - The FindingConfig struct with the user's configuration.
///
/// # Returns
///
/// The result of the export findings scheduler, DeepFinderError otherwise.
///
pub fn export_findings_scheduler(duplicates: &[DuplicateFile], config: &FindingConfig) -> Result<(), DeepFinderError> {
    match &config.output {
        CliOutput::Standard => { simple_display(duplicates, config.include_hashes_in_output); Ok(()) },
        CliOutput::JsonStdin => json_display(duplicates, None, config.include_hashes_in_output),
        CliOutput::CsvStdin => csv_display(duplicates, None, config.include_hashes_in_output),
        CliOutput::XmlStdin => xml_display(duplicates, None, config.include_hashes_in_output),
        CliOutput::JsonFile(path) => json_display(duplicates, Some(path), config.include_hashes_in_output),
        CliOutput::CsvFile(path) => csv_display(duplicates, Some(path), config.include_hashes_in_output),
        CliOutput::XmlFile(path) => xml_display(duplicates, Some(path), config.include_hashes_in_output),
    }
}

/// This function displays the findings in a simple text format.
///
/// # Arguments
///
/// * `duplicates` - Array of DuplicateFile structs containing the findings.
///
fn simple_display(duplicates: &[DuplicateFile], include_hashes: bool) {
    if duplicates.is_empty() {
        println!("No duplicate files found.");
        return;
    }

    println!("{} duplicate files found:", duplicates.len());
    for duplicate in duplicates {
        println!("Duplicate file found: {}", duplicate.name);
        // Sorted for a deterministic, diffable output (HashSet/HashMap order is not stable).
        let mut sorted_paths: Vec<&str> = duplicate.paths.iter().map(String::as_str).collect();
        sorted_paths.sort();
        sorted_paths.into_iter().for_each(|path| println!(" - {path}"));

        println!("Occurrences: {}", duplicate.paths.len());
        if include_hashes && let Some(checksums) = &duplicate.checksums {
            let mut entries: Vec<(&str, &str)> = checksums.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            entries.sort();
            for (algo, checksum) in entries { println!("Checksum ({algo}) : {checksum}"); }
        }
        println!();
    }
}

/// This function displays the findings in JSON format.
///
/// # Arguments
///
/// * `duplicates` - Array of DuplicateFile structs containing the findings.
/// * `path` - An optional path to save the JSON output.
///
/// # Returns
///
/// Result<(), DeepFinderError> - Returns Ok if the display (and saving if a path was specified) is successful, DeepFinderError otherwise.
///
fn json_display(duplicates: &[DuplicateFile], path: Option<&str>, include_hashes: bool) -> Result<(), DeepFinderError> {
    let json_values: Vec<DuplicateFileSerialized> = duplicates.iter().enumerate().map(|(idx, d)| {
        let mut paths: Vec<&str> = d.paths.iter().map(String::as_str).collect();
        paths.sort();
        let checksums: Option<Vec<(&str, &str)>> = if include_hashes {
            d.checksums.as_ref().map(|map| {
                let mut entries: Vec<(&str, &str)> = map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                entries.sort();
                entries
            })
        } else {
            None
        };
        DuplicateFileSerialized {
            index: idx + 1,
            paths,
            name: &d.name,
            checksums,
            size: d.size,
        }
    }).collect();

    let json_data: String = serde_json::to_string(&json_values)
        .map_err(|e| DeepFinderError::SystemError(SystemError::UnableToSerialize("json".to_string(), e.to_string())))?;
    
    if let Some(file_path) = path {
        fs::write(file_path, json_data)
            .map_err(|e| DeepFinderError::SystemError(SystemError::UnableToCreateFile(file_path.to_string(), e.to_string())))?;
    } else {
        println!("{}", json_data);
    }

    Ok(())
}

/// This function displays the findings in CSV format.
///
/// # Arguments
///
/// * `duplicates` - Array of DuplicateFile structs containing the findings.
/// * `path` - An optional path to save the CSV output.
///
/// # Returns
///
/// Result<(), DeepFinderError> - Returns Ok if the display (and saving if a path was specified) is successful, DeepFinderError otherwise.
///
fn csv_display(duplicates: &[DuplicateFile], path: Option<&str>, include_hashes: bool) -> Result<(), DeepFinderError> {
    let header: Vec<&str> = if include_hashes {
        ["Index", "Filename", "Paths", "Occurrences", "Size", "Checksums"].to_vec()
    } else {
        ["Index", "Filename", "Paths", "Occurrences", "Size"].to_vec()
    };

    let mut wtr: csv::Writer<Vec<u8>> = WriterBuilder::new().delimiter(b';').from_writer(vec![]);
    wtr.write_record(&header)
        .map_err(|e| DeepFinderError::SystemError(SystemError::UnableToSerialize("csv".to_string(), e.to_string())))?;

    for (idx, file) in duplicates.iter().enumerate() {
        // Sort the paths so the CSV output is deterministic across runs
        // (HashSet iteration order is not stable).
        let mut sorted_paths: Vec<&str> = file.paths.iter().map(String::as_str).collect();
        sorted_paths.sort();
        let paths_str: String = sorted_paths.join("\n");

        if include_hashes {
            let checksums_str: String =  file.checksums.as_ref().map_or_else(
                || "N/A".to_string(),
                |checksums| {
                    let mut entries: Vec<(&str, &str)> = checksums.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                    entries.sort();
                    entries
                        .into_iter()
                        .map(|(algo, checksum)| format!("{}:{}", algo, checksum))
                        .collect::<Vec<_>>()
                        .join("\n")
                },
            );
            
            wtr.write_record(
                [
                    &(idx + 1).to_string(),
                    &file.name,
                    &paths_str,
                    &file.paths.len().to_string(),
                    &file.size.to_string(),
                    &checksums_str,
                ]
            ).map_err(|e| DeepFinderError::SystemError(SystemError::UnableToSerialize("csv".to_string(), e.to_string())))?;
        } else {
            wtr.write_record(
                [   
                    &(idx + 1).to_string(),
                    &file.name,
                    &paths_str,
                    &file.paths.len().to_string(),
                    &file.size.to_string(),
                ]
            ).map_err(|e| DeepFinderError::SystemError(SystemError::UnableToSerialize("csv".to_string(), e.to_string())))?;
        }
        
    }
    
    let csv_data: String = match wtr.into_inner() {
        Ok(buffer) => String::from_utf8(buffer)
            .map_err(|e| DeepFinderError::SystemError(SystemError::UnableToSerialize("csv".to_string(), e.to_string())))?,
        // Flush errors (full disk, broken pipe, ...) must NOT be swallowed:
        // previously `unwrap_or_default()` silently produced an empty CSV.
        Err(e) => return Err(DeepFinderError::SystemError(SystemError::UnableToSerialize("csv".to_string(), e.to_string()))),
    };

    if let Some(file_path) = path {
        fs::write(file_path, csv_data)
            .map_err(|e| DeepFinderError::SystemError(SystemError::UnableToCreateFile(file_path.to_string(), e.to_string())))?;
    } else {
        println!("{}", csv_data);
    }

    Ok(())
}

/// This function displays the findings in XML format.
///
/// # Arguments
///
/// * `duplicates` - Array of DuplicateFile structs containing the findings.
/// * `path` - An optional path to save the XML output.
///
/// # Returns
///
/// Result<(), DeepFinderError> - Returns Ok if the display (and saving if a path was specified) is successful, DeepFinderError otherwise.
///
fn xml_display(duplicates: &[DuplicateFile], path: Option<&str>, include_hashes: bool) -> Result<(), DeepFinderError> {
    #[derive(Serialize)]
    #[serde(rename = "duplicate_files")]
    struct DuplicateFilesWrapper<'a> {
        #[serde(rename = "duplicate_file")]
        files: Vec<DuplicateFileSerialized<'a>>,
    }

    let xml_values: Vec<DuplicateFileSerialized> = duplicates.iter().enumerate().map(|(idx, d)| {
        let mut paths: Vec<&str> = d.paths.iter().map(String::as_str).collect();
        paths.sort();
        let checksums: Option<Vec<(&str, &str)>> = if include_hashes {
            d.checksums.as_ref().map(|map| {
                let mut entries: Vec<(&str, &str)> = map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                entries.sort();
                entries
            })
        } else {
            None
        };
        DuplicateFileSerialized {
            index: idx + 1,
            paths,
            name: &d.name,
            checksums,
            size: d.size,
        }
    }).collect();
    let wrapper: DuplicateFilesWrapper = DuplicateFilesWrapper { files: xml_values };
    let xml_data: String = serde_xml_rs::to_string(&wrapper)
        .map_err(|e| DeepFinderError::SystemError(SystemError::UnableToSerialize("xml".to_string(), e.to_string())))?;
    
    if let Some(file_path) = path {
        fs::write(file_path, xml_data)
            .map_err(|e| DeepFinderError::SystemError(SystemError::UnableToCreateFile(file_path.to_string(), e.to_string())))?;
    } else {
        println!("{}", xml_data);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_json_display_to_stdout() {
        let duplicates: Vec<DuplicateFile> = vec![
            DuplicateFile {
                name: "file1.txt".to_string(),
                paths: ["path1".to_string(), "path2".to_string()].into_iter().collect(),
                size: 123,
                checksums: None,
            }
        ];
        assert!(json_display(&duplicates, None, true).is_ok());
    }

    #[test]
    fn test_json_display_to_file() {
        let duplicates: Vec<DuplicateFile> = vec![
            DuplicateFile {
                name: "file2.txt".to_string(),
                paths: ["pathA".to_string(), "pathB".to_string()].into_iter().collect(),
                size: 456,
                checksums: None,
            }
        ];
        let test_path: &'static str = "test_output.json";
        assert!(json_display(&duplicates, Some(test_path), false).is_ok());

        let content: String = fs::read_to_string(test_path).expect("File should exist");
        assert!(content.contains("file2.txt"));
        let _ = fs::remove_file(test_path);
    }

    #[test]
    fn test_csv_display_to_stdout() {
        let duplicates: Vec<DuplicateFile> = vec![
            DuplicateFile {
                name: "file1.txt".to_string(),
                paths: ["path1".to_string(), "path2".to_string()].into_iter().collect(),
                size: 123,
                checksums: None,
            }
        ];
        assert!(csv_display(&duplicates, None, false).is_ok());
    }

    #[test]
    fn test_csv_display_to_file() {
        let duplicates: Vec<DuplicateFile> = vec![
            DuplicateFile {
                name: "file2.txt".to_string(),
                paths: ["pathA".to_string(), "pathB".to_string()].into_iter().collect(),
                size: 456,
                checksums: None,
            }
        ];
        
        let test_path: &'static str = "test_output.csv";
        assert!(csv_display(&duplicates, Some(test_path), true).is_ok());
        
        let content: String = fs::read_to_string(test_path).expect("File should exist");
        assert!(content.contains("file2.txt"));
        let _ = fs::remove_file(test_path);
    }

    #[test]
    fn test_xml_display_to_stdout() {
        let duplicates: Vec<DuplicateFile> = vec![
            DuplicateFile {
                name: "file1.txt".to_string(),
                paths: ["path1".to_string(), "path2".to_string()].into_iter().collect(),
                size: 123,
                checksums: None,
            }
        ];
        assert!(xml_display(&duplicates, None, false).is_ok());
    }

    #[test]
    fn test_xml_display_to_file() {
        let duplicates: Vec<DuplicateFile> = vec![
            DuplicateFile {
                name: "file2.txt".to_string(),
                paths: ["pathA".to_string(), "pathB".to_string()].into_iter().collect(),
                size: 456,
                checksums: None,
            }
        ];
        
        let test_path: &'static str = "test_output.xml";
        assert!(xml_display(&duplicates, Some(test_path), true).is_ok());
        
        let content: String = fs::read_to_string(test_path).expect("File should exist");
        assert!(content.contains("file2.txt"));
        let _ = fs::remove_file(test_path);
    }
}