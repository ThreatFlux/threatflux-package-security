//! Java package analyzer

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::Path;
use zip::ZipArchive;
use zip::read::ZipFile;

use crate::core::risk::{Finding, FindingType, RiskLevel};
use crate::core::{
    AnalysisResult, DependencyAnalysis, MaliciousPattern, PackageAnalyzer, PackageInfo,
    PackageMetadata, RiskAssessment, RiskCalculator, SupplyChainSignal, Vulnerability,
};

/// Java package information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JavaPackage {
    pub metadata: PackageMetadata,
    pub archive_type: JavaArchiveType,
    pub main_class: Option<String>,
    pub manifest_attributes: BTreeMap<String, String>,
    /// Whether the archive contains a JAR-style signature block filename.
    /// This is a presence signal, not cryptographic verification.
    pub has_signature_block_entry: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum JavaArchiveType {
    Jar,
    War,
    Ear,
    Apk,
    Aar,
}

impl PackageInfo for JavaPackage {
    fn metadata(&self) -> &PackageMetadata {
        &self.metadata
    }

    fn package_type(&self) -> &str {
        "java"
    }

    fn custom_attributes(&self) -> BTreeMap<String, serde_json::Value> {
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "archive_type".to_string(),
            serde_json::json!(self.archive_type),
        );
        attrs.insert("main_class".to_string(), serde_json::json!(self.main_class));
        attrs.insert(
            "has_signature_block_entry".to_string(),
            serde_json::json!(self.has_signature_block_entry),
        );
        attrs
    }
}

/// Java analysis result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JavaAnalysisResult {
    pub package: JavaPackage,
    pub risk_assessment: RiskAssessment,
    pub dependency_analysis: DependencyAnalysis,
    pub vulnerabilities: Vec<Vulnerability>,
    pub malicious_patterns: Vec<MaliciousPattern>,
    pub security_analysis: JavaSecurityAnalysis,
    pub vulnerability_database: Option<crate::core::DatabaseMetadata>,
}

impl AnalysisResult for JavaAnalysisResult {
    fn package_info(&self) -> &dyn PackageInfo {
        &self.package
    }

    fn risk_assessment(&self) -> &RiskAssessment {
        &self.risk_assessment
    }

    fn dependency_analysis(&self) -> &DependencyAnalysis {
        &self.dependency_analysis
    }

    fn vulnerabilities(&self) -> &[Vulnerability] {
        &self.vulnerabilities
    }

    fn malicious_patterns(&self) -> &[MaliciousPattern] {
        &self.malicious_patterns
    }

    fn vulnerability_database_metadata(&self) -> Option<&crate::core::DatabaseMetadata> {
        self.vulnerability_database.as_ref()
    }

    fn to_json(&self) -> Result<serde_json::Value> {
        Ok(serde_json::to_value(self)?)
    }
}

/// Java-specific security analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JavaSecurityAnalysis {
    pub has_native_libraries: bool,
}

/// What the entries and the manifest of an archive say.
#[derive(Debug)]
struct ArchiveInspection {
    package: JavaPackage,
    security_analysis: JavaSecurityAnalysis,
    /// Names that more than one entry has, with the number of those entries.
    repeated_names: BTreeMap<String, usize>,
}

/// Java package analyzer
pub struct JavaAnalyzer;

impl JavaAnalyzer {
    /// Create a new Java analyzer
    pub fn new() -> Result<Self> {
        Ok(Self)
    }

    /// Detect archive type from file extension
    fn detect_archive_type(path: &Path) -> Option<JavaArchiveType> {
        match path.extension().and_then(|e| e.to_str()) {
            Some(ext) if ext.eq_ignore_ascii_case("jar") => Some(JavaArchiveType::Jar),
            Some(ext) if ext.eq_ignore_ascii_case("war") => Some(JavaArchiveType::War),
            Some(ext) if ext.eq_ignore_ascii_case("ear") => Some(JavaArchiveType::Ear),
            Some(ext) if ext.eq_ignore_ascii_case("apk") => Some(JavaArchiveType::Apk),
            Some(ext) if ext.eq_ignore_ascii_case("aar") => Some(JavaArchiveType::Aar),
            _ => None,
        }
    }

    /// Inspect a Java archive without extracting it.
    fn inspect_archive(path: &Path) -> Result<ArchiveInspection> {
        let archive_type = Self::detect_archive_type(path)
            .ok_or_else(|| anyhow::anyhow!("unsupported Java archive extension"))?;
        let (mut file, opened_metadata) = open_archive(path)?;
        preflight_zip_directory(&mut file, opened_metadata.len())?;
        let final_identity_handle = file.try_clone()?;
        let mut archive = ZipArchive::new(file).context("invalid Java ZIP archive")?;
        if archive.len() > crate::limits::MAX_ARCHIVE_ENTRIES {
            bail!(
                "Java archive exceeds the {}-entry limit",
                crate::limits::MAX_ARCHIVE_ENTRIES
            );
        }

        let entries = inspect_entries(&mut archive)?;
        let manifest_attributes = match entries.manifest_index {
            Some(index) => read_manifest(&mut archive, index)?,
            None => BTreeMap::new(),
        };
        let repeated_names = repeated_entry_names(
            &final_identity_handle,
            archive.central_directory_start(),
            entries.last_header,
        )?;
        check_unchanged(&final_identity_handle, &opened_metadata)?;

        let metadata = java_metadata(path, &manifest_attributes);
        validate_java_metadata(&metadata)?;
        Ok(ArchiveInspection {
            package: JavaPackage {
                metadata,
                archive_type,
                main_class: manifest_attributes.get("main-class").cloned(),
                manifest_attributes,
                has_signature_block_entry: entries.has_signature_block,
            },
            security_analysis: JavaSecurityAnalysis {
                has_native_libraries: entries.has_native_libraries,
            },
            repeated_names,
        })
    }
}

#[async_trait]
impl PackageAnalyzer for JavaAnalyzer {
    type Package = JavaPackage;
    type Analysis = JavaAnalysisResult;

    async fn analyze(&self, path: &Path) -> Result<Self::Analysis> {
        crate::utils::require_tokio_runtime()?;
        let archive_path = path.to_path_buf();
        let ArchiveInspection {
            package,
            security_analysis,
            repeated_names,
        } = tokio::task::spawn_blocking(move || Self::inspect_archive(&archive_path))
            .await
            .context("Java archive inspection task failed")??;
        let dependency_analysis = DependencyAnalysis::default();

        // Manifest values are metadata, not executable code. Bytecode inspection
        // is outside this analyzer's current capability boundary.
        let malicious_patterns = vec![];

        let mut vulnerabilities = vec![];
        for dep in &dependency_analysis.dependency_tree {
            vulnerabilities.extend(dep.vulnerabilities.clone());
        }

        // Calculate risk assessment
        let risk_calculator = RiskCalculator::new();
        let supply_chain_signal = if security_analysis.has_native_libraries {
            Some(SupplyChainSignal {
                score: 30.0,
                description: "Native library entries detected".to_string(),
                evidence: vec!["Archive contains .so, .dll, or .dylib entries".to_string()],
                mitigation: Some(
                    "Review native binaries for the target platforms before deployment".to_string(),
                ),
            })
        } else {
            None
        };

        let risk_score = risk_calculator.calculate(
            &vulnerabilities,
            &malicious_patterns,
            // Archive filenames do not establish authoritative Maven coordinates.
            false,
            supply_chain_signal,
            50.0, // Default maintenance score
        )?;

        let risk_assessment = RiskAssessment {
            risk_score: risk_score.clone(),
            summary: format!(
                "Java archive '{}' has {} risk",
                package.metadata.name.escape_default(),
                risk_score.risk_level
            ),
            detailed_findings: repeated_names_finding(&package, &repeated_names)
                .into_iter()
                .collect(),
            recommendations: vec![],
            security_posture: crate::core::SecurityPosture {
                vulnerability_matches_present: !vulnerabilities.is_empty(),
                high_severity_pattern_matches_present: false,
                supply_chain_risks: security_analysis.has_native_libraries,
                actively_maintained: None,
                // Signature blocks are only detected, never cryptographically
                // verified or tied to a trusted identity.
                trusted_publisher: None,
                security_practices_score: None,
            },
        };

        Ok(JavaAnalysisResult {
            package,
            risk_assessment,
            dependency_analysis,
            vulnerabilities,
            malicious_patterns,
            security_analysis,
            vulnerability_database: None,
        })
    }

    fn can_analyze(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|metadata| {
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .map(|ext| {
                        ["jar", "war", "ear", "apk", "aar"]
                            .iter()
                            .any(|supported| ext.eq_ignore_ascii_case(supported))
                    })
                    .unwrap_or(false)
        })
    }

    fn name(&self) -> &str {
        "Java Package Analyzer"
    }

    fn supported_extensions(&self) -> Vec<&str> {
        vec!["jar", "war", "ear", "apk", "aar"]
    }
}

/// Open an archive that is a regular file within the size limit, and return its metadata too.
fn open_archive(path: &Path) -> Result<(std::fs::File, std::fs::Metadata)> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect Java archive {path:?}"))?;
    if metadata.file_type().is_symlink() {
        bail!("refusing symlinked Java archive: {path:?}");
    }
    if !metadata.is_file() {
        bail!("Java archive is not a regular file: {path:?}");
    }
    if metadata.len() > crate::limits::MAX_ARCHIVE_BYTES {
        bail!(
            "Java archive exceeds the {}-byte compressed-size limit",
            crate::limits::MAX_ARCHIVE_BYTES
        );
    }

    let file = std::fs::File::open(path)
        .with_context(|| format!("failed to open Java archive {path:?}"))?;
    let opened_metadata = file.metadata()?;
    if !same_file_identity(&metadata, &opened_metadata) {
        bail!("Java archive changed while it was being opened");
    }
    if opened_metadata.len() > crate::limits::MAX_ARCHIVE_BYTES
        || opened_metadata.len() != metadata.len()
    {
        bail!("Java archive changed size while it was being opened");
    }
    Ok((file, opened_metadata))
}

fn check_unchanged(file: &std::fs::File, opened_metadata: &std::fs::Metadata) -> Result<()> {
    let final_metadata = file.metadata()?;
    if !same_file_identity(opened_metadata, &final_metadata)
        || final_metadata.len() != opened_metadata.len()
    {
        bail!("Java archive changed during analysis");
    }
    Ok(())
}

/// What the entry headers of an archive say.
#[derive(Debug, Default)]
struct EntrySummary {
    /// Where the last header that the ZIP reader read starts. It never drops that one.
    last_header: Option<u64>,
    manifest_index: Option<usize>,
    has_signature_block: bool,
    has_native_libraries: bool,
}

/// Check the header of every entry, and refuse the archive if one is unsafe or too large.
fn inspect_entries(archive: &mut ZipArchive<std::fs::File>) -> Result<EntrySummary> {
    let mut summary = EntrySummary::default();
    let mut total_uncompressed = 0u64;
    for index in 0..archive.len() {
        let entry = archive.by_index(index)?;
        let name = entry
            .name()
            .context("Java archive contains an invalid entry name")?;
        check_entry(&entry, &name)?;
        summary.last_header = summary.last_header.max(Some(entry.central_header_start()));
        total_uncompressed = total_uncompressed
            .checked_add(entry.size())
            .ok_or_else(|| anyhow::anyhow!("Java archive size accounting overflow"))?;
        if total_uncompressed > crate::limits::MAX_ARCHIVE_TOTAL_UNCOMPRESSED_BYTES {
            bail!("Java archive exceeds the aggregate uncompressed-size limit");
        }

        if name == "META-INF/MANIFEST.MF" {
            summary.manifest_index = Some(index);
            if entry.size() > crate::limits::MAX_MANIFEST_BYTES {
                bail!("Java manifest exceeds the configured size limit");
            }
        }
        let lowercase_name = name.to_ascii_lowercase();
        summary.has_signature_block |= is_signature_block_name(&lowercase_name);
        summary.has_native_libraries |= !entry.is_dir() && is_native_library_name(&lowercase_name);
    }
    Ok(summary)
}

fn check_entry(entry: &ZipFile<'_, std::fs::File>, name: &str) -> Result<()> {
    if name.len() > crate::limits::MAX_ARCHIVE_ENTRY_NAME_BYTES {
        bail!("Java archive contains an overlong entry name");
    }
    if is_unsafe_archive_entry_name(name) || entry.enclosed_name().is_none() {
        bail!("Java archive contains an unsafe entry path");
    }
    if entry.is_symlink() {
        bail!("Java archive contains a symbolic-link entry");
    }
    if entry.encrypted() {
        bail!("encrypted Java archive entries are unsupported");
    }
    if entry.size() > crate::limits::MAX_ARCHIVE_ENTRY_BYTES {
        bail!("Java archive entry exceeds the configured uncompressed-size limit");
    }
    Ok(())
}

fn is_signature_block_name(lowercase_name: &str) -> bool {
    lowercase_name
        .strip_prefix("meta-inf/")
        .filter(|name| !name.contains('/'))
        .and_then(|name| name.rsplit_once('.'))
        .is_some_and(|(base, extension)| {
            !base.is_empty() && matches!(extension, "rsa" | "dsa" | "ec")
        })
}

fn is_native_library_name(lowercase_name: &str) -> bool {
    [".so", ".dll", ".dylib"]
        .iter()
        .any(|extension| lowercase_name.ends_with(extension))
}

fn read_manifest(
    archive: &mut ZipArchive<std::fs::File>,
    index: usize,
) -> Result<BTreeMap<String, String>> {
    let mut manifest = archive.by_index(index)?;
    let mut bytes = Vec::with_capacity(usize::try_from(manifest.size()).unwrap_or(0));
    manifest
        .by_ref()
        .take(crate::limits::MAX_MANIFEST_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > crate::limits::MAX_MANIFEST_BYTES {
        bail!("Java manifest exceeds the configured size limit");
    }
    let content = String::from_utf8(bytes).context("Java manifest is not valid UTF-8")?;
    parse_manifest(&content)
}

/// The package metadata that the file name and the manifest give.
fn java_metadata(path: &Path, manifest: &BTreeMap<String, String>) -> PackageMetadata {
    let first_of = |keys: [&str; 2]| keys.iter().find_map(|key| manifest.get(*key)).cloned();
    PackageMetadata {
        name: path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string(),
        version: first_of(["implementation-version", "bundle-version"])
            .unwrap_or_else(|| "unknown".to_string()),
        description: first_of(["bundle-description", "implementation-title"]),
        author: first_of(["implementation-vendor", "bundle-vendor"]),
        license: manifest.get("bundle-license").cloned(),
        homepage: manifest.get("bundle-docurl").cloned(),
        repository: None,
        keywords: vec![],
        publish_date: None,
    }
}

fn parse_manifest(content: &str) -> Result<BTreeMap<String, String>> {
    let mut attributes: BTreeMap<String, String> = BTreeMap::new();
    let mut current_key: Option<String> = None;

    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");
    for (line_number, line) in normalized.lines().enumerate() {
        if line.is_empty() {
            break;
        }
        if line.len() > 72 || line.contains('\0') {
            bail!("Java manifest contains an invalid physical line");
        }
        if let Some(continuation) = line.strip_prefix(' ') {
            let key = current_key
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Java manifest starts with a continuation line"))?;
            let value = attributes
                .get_mut(key)
                .ok_or_else(|| anyhow::anyhow!("invalid Java manifest continuation"))?;
            value.push_str(continuation);
            if value.len() > crate::limits::MAX_METADATA_FIELD_BYTES {
                bail!("Java manifest attribute exceeds the configured size limit");
            }
            continue;
        }

        let (key, value) = line
            .split_once(": ")
            .ok_or_else(|| anyhow::anyhow!("invalid Java manifest attribute"))?;
        if line_number == 0 && (key != "Manifest-Version" || !valid_manifest_version(value)) {
            bail!("Java manifest has no valid leading Manifest-Version attribute");
        }
        if key.is_empty()
            || key.len() > 70
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            bail!("invalid Java manifest attribute name");
        }
        if value.len() > crate::limits::MAX_METADATA_FIELD_BYTES {
            bail!("Java manifest attribute exceeds the configured size limit");
        }
        if attributes.len() == crate::limits::MAX_MANIFEST_ATTRIBUTES {
            bail!("Java manifest exceeds the configured attribute-count limit");
        }
        let key = key.to_ascii_lowercase();
        if attributes.insert(key.clone(), value.to_string()).is_some() {
            bail!("Java manifest contains a duplicate main attribute");
        }
        current_key = Some(key);
    }

    if !attributes.contains_key("manifest-version") {
        bail!("Java manifest has no valid leading Manifest-Version attribute");
    }
    Ok(attributes)
}

fn valid_manifest_version(value: &str) -> bool {
    value.split('.').all(|component| {
        !component.is_empty() && component.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn validate_java_metadata(metadata: &PackageMetadata) -> Result<()> {
    for value in [
        Some(metadata.name.as_str()),
        Some(metadata.version.as_str()),
        metadata.description.as_deref(),
        metadata.author.as_deref(),
        metadata.license.as_deref(),
        metadata.homepage.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if value.len() > crate::limits::MAX_METADATA_FIELD_BYTES {
            bail!("Java package metadata exceeds the configured field limit");
        }
    }
    Ok(())
}

/// The entries that have one name.
struct NameUse {
    entries: usize,
    /// The name that the ZIP reader gives the first of them.
    read_as: String,
    /// Whether the reader gives another of them a different name.
    mixed: bool,
}

/// The names that more than one entry has, with the number of those entries.
///
/// The ZIP reader keeps only the last entry with each name, so this reads the same headers in the
/// central directory again, up to the last one. An entry can have two names: a Unicode Path extra field replaces the
/// one in the header for this reader, but other tools can ignore the field. Both names count.
fn repeated_entry_names(
    file: &std::fs::File,
    directory_start: u64,
    last_header: Option<u64>,
) -> Result<BTreeMap<String, usize>> {
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(directory_start))?;
    let mut names: BTreeMap<String, NameUse> = BTreeMap::new();
    while Some(reader.stream_position()?) <= last_header {
        let (header_name, read_as) = read_entry_names(&mut reader)?;
        let mut count = |name: String| {
            let used = names.entry(name).or_insert_with(|| NameUse {
                entries: 0,
                read_as: read_as.clone(),
                mixed: false,
            });
            used.entries += 1;
            used.mixed |= used.read_as != read_as;
        };
        if header_name != read_as {
            count(header_name);
        }
        count(read_as.clone());
    }
    // If all entries with one name get the same other name, that one is enough
    names.retain(|name, used| used.entries > 1 && (used.mixed || used.read_as == *name));
    Ok(names
        .into_iter()
        .map(|(name, used)| (name, used.entries))
        .collect())
}

/// Read the next header in the central directory, and return the name in it and the name that the
/// ZIP reader gives the entry.
fn read_entry_names(reader: &mut impl Read) -> Result<(String, String)> {
    const FIXED_BYTES: usize = 46;
    let mut header = vec![0; FIXED_BYTES];
    reader.read_exact(&mut header)?;
    let length = |at: usize| usize::from(u16::from_le_bytes([header[at], header[at + 1]]));
    let name_end = FIXED_BYTES + length(28);
    let header_end = name_end + length(30) + length(32);
    header.resize(header_end, 0);
    reader.read_exact(&mut header[FIXED_BYTES..])?;

    let read_as = name_from_header(&header, name_end)?;
    // The same header without its extra fields and comment
    header.truncate(name_end);
    header[30..34].fill(0);
    Ok((name_from_header(&header, name_end)?, read_as))
}

/// The name that the ZIP reader gives the entry with this central directory header. To apply
/// extra fields and encodings as the reader does, this asks it about an archive with one entry.
fn name_from_header(header: &[u8], name_end: usize) -> Result<String> {
    let mut bytes = header.to_vec();
    bytes.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    bytes.extend(u32::try_from(header.len())?.to_le_bytes());
    bytes.extend([0; 6]);
    let archive = ZipArchive::new(Cursor::new(bytes)).context("invalid Java ZIP entry header")?;
    Ok(match archive.name_for_index(0) {
        Some(Ok(name)) => name.into_owned(),
        // Only an entry that the analysis doesn't use can still have an invalid name here
        _ => String::from_utf8_lossy(&header[46..name_end]).into_owned(),
    })
}

/// Archives from real build tools can have repeated names, so this is not an error.
fn repeated_names_finding(
    package: &JavaPackage,
    repeated_names: &BTreeMap<String, usize>,
) -> Option<Finding> {
    if repeated_names.is_empty() {
        return None;
    }
    let occur = match repeated_names.len() {
        1 => "1 entry name occurs".to_string(),
        count => format!("{count} entry names occur"),
    };
    Some(Finding {
        finding_type: FindingType::SuspiciousActivity,
        severity: RiskLevel::Medium,
        title: "Repeated entry names".to_string(),
        description: format!(
            "{occur} more than once. Tools can use different entries with the same name, and \
             this analysis can have skipped some of them. Build tools can cause this too, so \
             compare the entries before you rely on the archive."
        ),
        evidence: repeated_names
            .iter()
            .take(crate::limits::MAX_EVIDENCE_PER_PATTERN)
            .map(|(name, count)| format!("{}: {count} entries", name.escape_default()))
            .collect(),
        affected_components: vec![package.metadata.name.clone()],
    })
}

fn is_unsafe_archive_entry_name(name: &str) -> bool {
    name.is_empty()
        || name.starts_with('/')
        || name.bytes().any(|byte| matches!(byte, b'\\' | b'\0'))
        || (name.len() >= 2
            && name.as_bytes()[0].is_ascii_alphabetic()
            && name.as_bytes()[1] == b':')
        || name
            .split('/')
            .any(|component| component == ".." || component == ".")
        || name.contains("//")
}

fn preflight_zip_directory(file: &mut std::fs::File, file_len: u64) -> Result<()> {
    const EOCD_MIN_BYTES: u64 = 22;
    const MAX_COMMENT_BYTES: u64 = u16::MAX as u64;
    if file_len < EOCD_MIN_BYTES {
        bail!("Java archive is too short to contain a ZIP directory");
    }
    let tail_len = file_len.min(EOCD_MIN_BYTES + MAX_COMMENT_BYTES);
    file.seek(SeekFrom::End(-i64::try_from(tail_len)?))?;
    let mut tail = vec![0u8; usize::try_from(tail_len)?];
    file.read_exact(&mut tail)?;

    let eocd_offset = (0..=tail.len() - EOCD_MIN_BYTES as usize)
        .rev()
        .find(|offset| {
            tail[*offset..].starts_with(b"PK\x05\x06")
                && read_u16(&tail[*offset + 20..*offset + 22]).is_some_and(|comment_len| {
                    *offset + EOCD_MIN_BYTES as usize + usize::from(comment_len) == tail.len()
                })
        })
        .ok_or_else(|| anyhow::anyhow!("Java archive has no valid ZIP end record"))?;
    let eocd = &tail[eocd_offset..eocd_offset + EOCD_MIN_BYTES as usize];
    let disk = read_u16(&eocd[4..6]).unwrap_or(u16::MAX);
    let directory_disk = read_u16(&eocd[6..8]).unwrap_or(u16::MAX);
    let entries_on_disk = read_u16(&eocd[8..10]).unwrap_or(u16::MAX);
    let entries = read_u16(&eocd[10..12]).unwrap_or(u16::MAX);
    let directory_size = read_u32(&eocd[12..16]).unwrap_or(u32::MAX);
    let directory_offset = read_u32(&eocd[16..20]).unwrap_or(u32::MAX);

    if disk != 0 || directory_disk != 0 || entries_on_disk != entries {
        bail!("multi-disk Java ZIP archives are unsupported");
    }
    if entries == u16::MAX || directory_size == u32::MAX || directory_offset == u32::MAX {
        bail!("ZIP64 Java archives are unsupported by the bounded preflight");
    }
    if usize::from(entries) > crate::limits::MAX_ARCHIVE_ENTRIES {
        bail!("Java archive exceeds the configured entry limit");
    }
    if u64::from(directory_size) > crate::limits::MAX_ARCHIVE_DIRECTORY_BYTES {
        bail!("Java ZIP central directory exceeds the configured size limit");
    }
    let directory_end = u64::from(directory_offset)
        .checked_add(u64::from(directory_size))
        .ok_or_else(|| anyhow::anyhow!("Java ZIP directory size overflow"))?;
    if directory_end > file_len {
        bail!("Java ZIP central directory lies outside the archive");
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(())
}

fn read_u16(bytes: &[u8]) -> Option<u16> {
    bytes.try_into().ok().map(u16::from_le_bytes)
}

fn read_u32(bytes: &[u8]) -> Option<u32> {
    bytes.try_into().ok().map(u32::from_le_bytes)
}

#[cfg(unix)]
fn same_file_identity(before: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    before.dev() == opened.dev() && before.ino() == opened.ino()
}

#[cfg(not(unix))]
fn same_file_identity(before: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    before.file_type() == opened.file_type() && before.len() == opened.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::{FullFileOptions, SimpleFileOptions};

    fn write_zip(path: &Path, entries: Vec<(&str, Vec<u8>)>) {
        let file = std::fs::File::create(path).expect("create test archive");
        let mut writer = zip::ZipWriter::new(file);
        for (name, content) in entries {
            writer
                .start_file(name, SimpleFileOptions::default())
                .expect("start archive entry");
            writer.write_all(&content).expect("write archive entry");
        }
        writer.finish().expect("finish test archive");
    }

    /// An archive with these entries, in which names can occur more than once. The ZIP writer
    /// refuses that, so each entry is written with its number as its last three bytes, which
    /// are then replaced.
    fn write_zip_with_repeated_names(path: &Path, entries: Vec<(&str, Vec<u8>)>) {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let mut names = Vec::new();
        for (index, (name, content)) in entries.into_iter().enumerate() {
            let written = format!("{}{index:03}", &name[..name.len() - 3]);
            if content == SYMLINK {
                writer
                    .add_symlink(&*written, "target", SimpleFileOptions::default())
                    .expect("add symbolic link");
            } else {
                let mut options = FullFileOptions::default();
                if content == UNICODE_PATH {
                    options
                        .add_extra_field(0x7075, UNICODE_PATH, false)
                        .expect("add Unicode Path");
                }
                writer
                    .start_file(&*written, options)
                    .expect("start archive entry");
                writer.write_all(&content).expect("write archive entry");
            }
            names.push((written, name.to_owned()));
        }
        let mut bytes = writer.finish().expect("finish test archive").into_inner();
        for (written, name) in names {
            // In the local header and in the central directory
            for _ in 0..2 {
                let at = bytes
                    .windows(written.len())
                    .position(|window| window == written.as_bytes())
                    .expect("entry name in archive");
                bytes[at..at + name.len()].copy_from_slice(name.as_bytes());
            }
        }
        std::fs::write(path, bytes).expect("write test archive");
    }

    const SYMLINK: &[u8] = b"symbolic link";
    /// Version 1, the CRC-32 of `cafe.txt`, and the name that replaces it
    const UNICODE_PATH: &[u8] = b"\x01\x40\x75\x63\x3acaf\xc3\xa9.txt";

    async fn analyze(path: &Path) -> JavaAnalysisResult {
        JavaAnalyzer::new()
            .expect("construct analyzer")
            .analyze(path)
            .await
            .expect("analyze archive")
    }

    #[tokio::test]
    async fn repeated_entry_names_are_a_finding_and_not_an_error() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("repeated.jar");
        write_zip_with_repeated_names(
            &path,
            vec![
                ("lib/data", SYMLINK.to_vec()),
                (
                    "META-INF/MANIFEST.MF",
                    b"Manifest-Version: 1.0\nImplementation-Version: 1.0\n".to_vec(),
                ),
                ("once.txt", vec![1]),
                (
                    "META-INF/MANIFEST.MF",
                    b"Manifest-Version: 1.0\nImplementation-Version: 2.0\n".to_vec(),
                ),
                ("lib/data", vec![1]),
                ("lib/data", vec![2]),
            ],
        );

        let result = analyze(&path).await;
        assert_eq!(result.package.metadata.version, "2.0");
        let [finding] = &result.risk_assessment.detailed_findings[..] else {
            panic!("expected one finding: {:?}", result.risk_assessment);
        };
        assert_eq!(finding.finding_type, FindingType::SuspiciousActivity);
        assert_eq!(finding.severity, RiskLevel::Medium);
        assert!(finding.description.starts_with("2 entry names"));
        assert_eq!(
            finding.evidence,
            ["META-INF/MANIFEST.MF: 2 entries", "lib/data: 3 entries"]
        );
        assert_eq!(finding.affected_components, ["repeated"]);

        // The score is that of the same archive without the repeated names
        let path = directory.path().join("unique.jar");
        write_zip(&path, vec![("once.txt", vec![1])]);
        let unique = analyze(&path).await;
        assert!(unique.risk_assessment.detailed_findings.is_empty());
        assert_eq!(
            result.risk_assessment.risk_score.total_score,
            unique.risk_assessment.risk_score.total_score
        );
    }

    #[tokio::test]
    async fn names_from_a_unicode_path_field_can_be_repeated() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("unicode.jar");
        let unicode = ("cafe.txt", UNICODE_PATH.to_vec());
        // The field applies only to the name that its checksum is for
        let other = ("cafe.bin", UNICODE_PATH.to_vec());
        let plain = ("cafe.txt", vec![1]);
        let renamed = ("café.txt", vec![1]);
        let (in_header, in_field) = ("cafe.txt: 2 entries", r"caf\u{e9}.txt");
        for (entries, evidence) in [
            (
                vec![unicode.clone(), unicode.clone(), other.clone()],
                vec![format!("{in_field}: 2 entries")],
            ),
            (
                vec![unicode.clone(), renamed.clone(), unicode.clone()],
                vec![format!("{in_field}: 3 entries")],
            ),
            // Java ignores the field, so the name in the header counts too
            (vec![unicode.clone(), plain.clone()], vec![in_header.into()]),
            (
                vec![unicode.clone(), plain, renamed],
                vec![in_header.into(), format!("{in_field}: 2 entries")],
            ),
            (vec![unicode, other], vec![]),
        ] {
            write_zip_with_repeated_names(&path, entries);
            let findings = analyze(&path).await.risk_assessment.detailed_findings;
            let found: Vec<_> = findings.into_iter().flat_map(|f| f.evidence).collect();
            assert_eq!(found, evidence);
        }
    }

    #[tokio::test]
    async fn repeated_names_come_from_the_headers_that_the_zip_reader_uses() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("ends.jar");
        let entries = vec![("lib/data", vec![1]), ("lib/data", vec![2])];
        write_zip_with_repeated_names(&path, entries);
        let bytes = std::fs::read(&path).expect("read test archive");
        let (headers, end) = bytes.split_at(bytes.len() - 22);
        let end_record = |entry_count: u8, comment: &[u8]| {
            let mut record = end.to_vec();
            (record[8], record[10]) = (entry_count, entry_count);
            record[20] = u8::try_from(comment.len()).expect("comment length");
            [&record, comment].concat()
        };

        // A stray header after the declared ones
        let mut stray = [headers, b"PK\x01\x02", end].concat();
        let size = stray.len() - 10;
        stray[size] += 4;
        // The reader uses the end record in the comment of the other one
        let more = end_record(1, &[&end_record(2, b"")[..], b"x"].concat());
        let none = end_record(
            2,
            &[&[b"PK\x05\x06", &[0; 18][..]].concat()[..], b"x"].concat(),
        );
        for (archive, evidence) in [
            (stray, vec!["lib/data: 2 entries"]),
            ([headers, &more].concat(), vec!["lib/data: 2 entries"]),
            ([headers, &none].concat(), vec![]),
        ] {
            std::fs::write(&path, archive).expect("write test archive");
            let findings = analyze(&path).await.risk_assessment.detailed_findings;
            let found: Vec<_> = findings.into_iter().flat_map(|f| f.evidence).collect();
            assert_eq!(found, evidence);
        }
    }

    #[tokio::test]
    async fn names_that_only_look_alike_are_not_repeated() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("alike.jar");
        let names = ["LICENSE", "license", "META-INF/LICENSE", "a/LICENSE"];
        write_zip(&path, names.map(|name| (name, vec![1])).to_vec());
        let result = analyze(&path).await;
        assert!(result.risk_assessment.detailed_findings.is_empty());
    }

    #[tokio::test]
    async fn repeated_names_are_listed_up_to_the_evidence_limit() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("many.jar");
        let names: Vec<_> = (0..100)
            .map(|index| format!("{index:03}\u{202e}/x.y"))
            .collect();
        write_zip_with_repeated_names(
            &path,
            names
                .iter()
                .flat_map(|name| [(name.as_str(), vec![1]), (name.as_str(), vec![2])])
                .collect(),
        );
        let result = analyze(&path).await;
        let finding = &result.risk_assessment.detailed_findings[0];
        assert!(finding.description.starts_with("100 entry names"));
        assert_eq!(
            finding.evidence.len(),
            crate::limits::MAX_EVIDENCE_PER_PATTERN
        );
        assert_eq!(finding.evidence[0], r"000\u{202e}/x.y: 2 entries");
    }

    #[test]
    fn valid_archive_parses_case_insensitive_manifest_and_continuation() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("sample.JAR");
        write_zip(
            &path,
            vec![
                (
                    "META-INF/MANIFEST.MF",
                    b"Manifest-Version: 1.0\rimplementation-version: 1.2.\r 3\rMain-Class: example.Main\rCustom_Attr: accepted\r\rignored: value\r".to_vec(),
                ),
                ("META-INF/SIGNATURE.RSA", vec![1]),
                ("lib/native.SO", vec![1]),
            ],
        );

        let inspection = JavaAnalyzer::inspect_archive(&path).expect("inspect archive");
        let package = inspection.package;
        assert_eq!(package.metadata.version, "1.2.3");
        assert_eq!(package.main_class.as_deref(), Some("example.Main"));
        assert_eq!(
            package
                .manifest_attributes
                .get("custom_attr")
                .map(String::as_str),
            Some("accepted")
        );
        assert!(package.has_signature_block_entry);
        assert!(inspection.security_analysis.has_native_libraries);
        assert!(!package.manifest_attributes.contains_key("ignored"));
    }

    #[tokio::test]
    async fn native_library_risk_evidence_does_not_claim_install_scripts() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("native.jar");
        write_zip(&path, vec![("lib/native.so", vec![1])]);

        let result = JavaAnalyzer::new()
            .expect("construct analyzer")
            .analyze(&path)
            .await
            .expect("analyze archive");
        let factor = result
            .risk_assessment
            .risk_score
            .factors
            .iter()
            .find(|factor| factor.category == crate::core::risk::RiskCategory::SupplyChain)
            .expect("supply-chain factor");
        assert!(factor.evidence.iter().any(|value| value.contains(".so")));
        assert!(
            factor
                .evidence
                .iter()
                .all(|value| !value.contains("Installation scripts"))
        );
    }

    #[test]
    fn nested_signature_like_file_is_not_a_signature_block_entry() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("nested.jar");
        write_zip(&path, vec![("META-INF/docs/example.RSA", vec![1])]);
        let inspection = JavaAnalyzer::inspect_archive(&path).expect("inspect archive");
        assert!(!inspection.package.has_signature_block_entry);
    }

    #[test]
    fn rejects_unsafe_paths_and_oversized_manifests() {
        let directory = tempfile::tempdir().expect("temporary directory");
        for (index, entry) in [
            "../../outside",
            "/etc/passwd",
            r"C:\temp\payload.dll",
            r"\\server\share\payload.dll",
        ]
        .into_iter()
        .enumerate()
        {
            let unsafe_path = directory.path().join(format!("unsafe-{index}.jar"));
            write_zip(&unsafe_path, vec![(entry, vec![1])]);
            assert!(
                JavaAnalyzer::inspect_archive(&unsafe_path)
                    .expect_err("unsafe path must fail")
                    .to_string()
                    .contains("unsafe entry path"),
                "accepted unsafe entry {entry:?}"
            );
        }

        let oversized_path = directory.path().join("oversized.jar");
        write_zip(
            &oversized_path,
            vec![(
                "META-INF/MANIFEST.MF",
                vec![b'a'; crate::limits::MAX_MANIFEST_BYTES as usize + 1],
            )],
        );
        assert!(
            JavaAnalyzer::inspect_archive(&oversized_path)
                .expect_err("oversized manifest must fail")
                .to_string()
                .contains("manifest")
        );
    }

    #[test]
    fn preflight_rejects_entry_count_before_zip_parser_allocation() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("count.jar");
        let entries = u16::try_from(crate::limits::MAX_ARCHIVE_ENTRIES + 1)
            .expect("test limit fits ZIP32 count");
        let mut eocd = Vec::from(*b"PK\x05\x06");
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&entries.to_le_bytes());
        eocd.extend_from_slice(&entries.to_le_bytes());
        eocd.extend_from_slice(&0u32.to_le_bytes());
        eocd.extend_from_slice(&0u32.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        std::fs::write(&path, eocd).expect("write synthetic EOCD");

        assert!(
            JavaAnalyzer::inspect_archive(&path)
                .expect_err("entry count must fail")
                .to_string()
                .contains("entry limit")
        );
    }

    #[test]
    fn manifest_keys_are_case_insensitive_and_duplicates_fail() {
        let error =
            parse_manifest("Manifest-Version: 1.0\nMain-Class: first\nmain-class: second\n")
                .expect_err("case-insensitive duplicate must fail");
        assert!(error.to_string().contains("duplicate"));
    }

    #[test]
    fn inspect_rejects_unsupported_extension_even_for_valid_zip() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("sample.zip");
        write_zip(&path, vec![("a", vec![1])]);
        assert!(
            JavaAnalyzer::inspect_archive(&path)
                .expect_err("extension must be enforced")
                .to_string()
                .contains("unsupported")
        );
    }
}
