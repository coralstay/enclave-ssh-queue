// ---
// title: DiffViewerSnapshotStore
// description: 불변 0400 임시 스냅샷 디렉토리 생성·원자 파일 쓰기·만료 스냅샷 정리 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 작업 트리 TOCTOU 변조를 막기 위한 mkdtemp 0700→0500 디렉토리 및 0400 스냅샷 파일 생성·정리를
//   하드닝된 Git 실행기(DiffViewerGitRunner)와 분리해 400줄·중첩 5 이하로 유지한다.
// [동작] 검증된 Git 객체 바이트를 O_NOFOLLOW·0400 읽기 전용 파일로 원자 저장하고 1시간 또는 32개 초과분을 정리한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 불변 스냅샷·권한·동시성 테스트로 검증한다.
// [한계] 로컬 임시 디렉토리(POSIX mkdtemp/chmod/fchmod) 환경 전용이다.

import Darwin
import Foundation

extension DiffViewerLauncher {
    /// Creates isolated, owner-only (`0700` -> sealed `0500`), atomic `mkdtemp()` snapshots with `0400` read-only files
    /// directly from Git objects (raw `Data`, zero working-tree TOCTOU fallback, zero binary corruption).
    public static func prepareImmutableSnapshots(
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String? = nil,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool = false,
        forceTextExtension: Bool = false
    ) throws -> (snapshotDir: URL, beforeURL: URL, afterURL: URL) {
        _ = try validateRelativePath(relativePath, inside: repoRoot)
        if let oldPath = oldRelativePath {
            _ = try validateRelativePath(oldPath, inside: repoRoot)
        }
        try validateGitRef(baseRef)
        try validateGitRef(headRef)

        cleanupStaleSnapshots()

        let baseRoot = try ensurePrivateSnapshotBaseDirectory()
        let snapshotDirectory = try createAtomicPrivateSubdirectory(inside: baseRoot)

        do {
            let rawBaseName = URL(fileURLWithPath: relativePath).lastPathComponent
            let safeBasename = sanitizeSnapshotBasename(rawBaseName, forceTextExtension: forceTextExtension)
            let contents = try resolveSnapshotContents(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: isReferenceOnly
            )

            let beforeURL = snapshotDirectory.appendingPathComponent("BEFORE_\(safeBasename)")
            let afterURL = snapshotDirectory.appendingPathComponent("AFTER_\(safeBasename)")
            try writeReadOnlySnapshotAtomically(data: contents.beforeData, to: beforeURL)
            try writeReadOnlySnapshotAtomically(data: contents.afterData, to: afterURL)
            _ = chmod(snapshotDirectory.path, 0o500)
            return (snapshotDirectory, beforeURL, afterURL)
        } catch {
            removeSnapshotDirectory(snapshotDirectory)
            throw error
        }
    }

    /// Removes stale temporary snapshot directories older than `maxAgeSeconds` (or beyond `maxKeep` newest).
    public static func cleanupStaleSnapshots(maxAgeSeconds: TimeInterval = 3600, maxKeep: Int = 32) {
        let baseRoot = snapshotBaseDirectoryURL()
        var rootStat = stat()
        guard lstat(baseRoot.path, &rootStat) == 0,
              (rootStat.st_mode & S_IFMT) == S_IFDIR,
              rootStat.st_uid == getuid()
        else { return }

        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: baseRoot,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return }

        let now = Date()
        var survivingDirectories: [(URL, Date)] = []
        for entryURL in entries where entryURL.lastPathComponent.hasPrefix("diff-") {
            let modifiedAt = (try? entryURL.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate)
                ?? .distantPast
            if now.timeIntervalSince(modifiedAt) > maxAgeSeconds {
                removeSnapshotDirectory(entryURL)
            } else {
                survivingDirectories.append((entryURL, modifiedAt))
            }
        }
        guard survivingDirectories.count > maxKeep else { return }
        let sortedByNewest = survivingDirectories.sorted { $0.1 > $1.1 }
        for (staleDirectoryURL, _) in sortedByNewest.dropFirst(maxKeep) {
            removeSnapshotDirectory(staleDirectoryURL)
        }
    }

    internal static func removeSnapshotDirectory(_ directoryURL: URL) {
        _ = chmod(directoryURL.path, 0o700)
        if let items = try? FileManager.default.contentsOfDirectory(
            at: directoryURL,
            includingPropertiesForKeys: nil
        ) {
            for itemURL in items {
                _ = chmod(itemURL.path, 0o600)
            }
        }
        try? FileManager.default.removeItem(at: directoryURL)
    }

    private static func resolveSnapshotContents(
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String?,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool
    ) throws -> (beforeData: Data, afterData: Data) {
        if isReferenceOnly {
            let outcome = readImmutableBlob(repoRoot: repoRoot, ref: headRef, relativePath: relativePath)
            if let errorMessage = outcome.errorMessage {
                throw DiffViewerError.snapshotFailed(errorMessage)
            }
            guard let content = outcome.data else {
                throw DiffViewerError.snapshotFailed("참조 파일의 불변 Git 스냅샷을 찾을 수 없습니다: \(relativePath)")
            }
            return (Data(), content)
        }

        let beforePath = oldRelativePath ?? relativePath
        let beforeData: Data
        if baseRef.isEmpty {
            beforeData = Data()
        } else {
            beforeData = try readBlobOrEmptyIfAbsent(
                repoRoot: repoRoot,
                objectSpec: "\(baseRef):\(beforePath)",
                label: "Git 스냅샷"
            )
        }

        let afterData: Data
        if headRef == stagedHeadSentinel {
            afterData = try readBlobOrEmptyIfAbsent(
                repoRoot: repoRoot,
                objectSpec: ":\(relativePath)",
                label: "Git 인덱스 스냅샷"
            )
        } else if !headRef.isEmpty {
            afterData = try readBlobOrEmptyIfAbsent(
                repoRoot: repoRoot,
                objectSpec: "\(headRef):\(relativePath)",
                label: "Git 스냅샷"
            )
        } else {
            throw DiffViewerError.snapshotFailed("비교할 Git 기준 커밋(headRef)이 비어 있습니다.")
        }
        return (beforeData, afterData)
    }

    private static func snapshotBaseDirectoryURL() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-ssh-queue-diffs-\(getuid())", isDirectory: true)
    }

    private static func ensurePrivateSnapshotBaseDirectory() throws -> URL {
        let baseURL = snapshotBaseDirectoryURL()
        var directoryStat = stat()
        if lstat(baseURL.path, &directoryStat) == 0 {
            guard (directoryStat.st_mode & S_IFMT) == S_IFDIR, directoryStat.st_uid == getuid() else {
                throw DiffViewerError.snapshotFailed("임시 스냅샷 기준 디렉토리 소유권/형식이 안전하지 않습니다.")
            }
            if (directoryStat.st_mode & 0o777) != 0o700, chmod(baseURL.path, 0o700) != 0 {
                throw DiffViewerError.snapshotFailed("임시 스냅샷 디렉토리 권한 0700 설정 실패")
            }
            return baseURL
        }

        guard mkdir(baseURL.path, 0o700) == 0 || errno == EEXIST else {
            throw DiffViewerError.snapshotFailed("임시 스냅샷 기준 디렉토리 생성 실패 (errno \(errno))")
        }
        guard lstat(baseURL.path, &directoryStat) == 0,
              (directoryStat.st_mode & S_IFMT) == S_IFDIR,
              directoryStat.st_uid == getuid()
        else {
            throw DiffViewerError.snapshotFailed("생성된 임시 스냅샷 디렉토리 검증 실패")
        }
        _ = chmod(baseURL.path, 0o700)
        return baseURL
    }

    private static func createAtomicPrivateSubdirectory(inside baseDirectory: URL) throws -> URL {
        let templatePath = baseDirectory.appendingPathComponent("diff-XXXXXXXXXXXX").path
        var cTemplate = Array(templatePath.utf8CString)
        let createdPointer = cTemplate.withUnsafeMutableBufferPointer { buffer -> UnsafeMutablePointer<CChar>? in
            guard let baseAddress = buffer.baseAddress else { return nil }
            return mkdtemp(baseAddress)
        }
        guard let pointer = createdPointer else {
            throw DiffViewerError.snapshotFailed("원자적 mkdtemp 스냅샷 디렉토리 생성 실패 (errno \(errno))")
        }
        return URL(fileURLWithPath: String(cString: pointer), isDirectory: true)
    }

    private static func writeReadOnlySnapshotAtomically(data: Data, to fileURL: URL) throws {
        let fileDescriptor = open(fileURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fileDescriptor >= 0 else {
            throw DiffViewerError.snapshotFailed("스냅샷 파일 생성 실패 (errno \(errno)): \(fileURL.lastPathComponent)")
        }
        defer { _ = close(fileDescriptor) }

        if !data.isEmpty, !UnixDomainSocketSupport.writeAll(fd: fileDescriptor, data: data) {
            throw DiffViewerError.snapshotFailed("스냅샷 파일 쓰기 실패 (errno \(errno))")
        }
        guard fchmod(fileDescriptor, 0o400) == 0 else {
            throw DiffViewerError.snapshotFailed("스냅샷 읽기 전용(0400) 권한 설정 실패 (errno \(errno))")
        }
    }
}
