// ---
// title: BlastRadiusTextMatcher
// description: 파일 참조 토큰 생성·UTF-8 바이트 식별자 스캔·O_NOFOLLOW 정규 파일 안전 읽기 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] UTF-8 바이트 단위 식별자·부분 문자열 고속 탐색과 O_NOFOLLOW 정규 파일 읽기를
//   참조 스캐너 오케스트레이션에서 분리해 파일 크기와 블록 중첩 깊이를 5 이하로 유지한다.
// [동작] 경로 토큰화, 단일 패스 ASCII 식별자 추출, 바이트 검색, 심볼릭 링크 비추적 파일 읽기를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 1-depth 참조 역추적·심볼릭 링크 차단·성능 테스트로 검증한다.
// [한계] O_NOFOLLOW 정규 파일 읽기는 최대 512KiB 이하 비바이너리 파일만 반환한다.

import Darwin
import Foundation

extension BlastRadiusAnalyzer {
    /// Generates high-precision file/module reference tokens for a modified relative path.
    public static func referenceTokens(for relativePath: String) -> (exact: [String], word: [String]) {
        let fileURL = URL(fileURLWithPath: relativePath)
        let filename = fileURL.lastPathComponent
        let fileExtension = fileURL.pathExtension.lowercased()
        let stem = fileExtension.isEmpty ? filename : String(filename.dropLast(fileExtension.count + 1))
        let lowerStem = stem.lowercased()

        var exactTokens: [String] = []
        if relativePath.contains("/") {
            exactTokens.append(relativePath)
        }
        if (!genericStemStoplist.contains(lowerStem) || !relativePath.contains("/")), filename.count >= 4 {
            exactTokens.append(filename)
        }

        var wordTokens: [String] = []
        if codeExtensions.contains(fileExtension),
           stem.count >= 4,
           !genericStemStoplist.contains(lowerStem)
        {
            wordTokens.append(stem)
        }
        return (Array(Set(exactTokens)), Array(Set(wordTokens)))
    }

    internal static func readSourceTextSafely(repoRoot: String, headRef: String, relativePath: String) -> String? {
        guard (try? DiffViewerLauncher.validateRelativePath(relativePath, inside: repoRoot)) != nil else {
            return nil
        }
        if !headRef.isEmpty {
            let objectSpec = (headRef == DiffViewerLauncher.stagedHeadSentinel)
                ? ":\(relativePath)"
                : "\(headRef):\(relativePath)"
            guard let data = runGitData(repoRoot: repoRoot, args: ["show", "--no-textconv", objectSpec], maxBytes: maxFileBytes),
                  !data.prefix(1024).contains(0)
            else { return nil }
            return String(decoding: data, as: UTF8.self)
        }
        guard let data = readRegularFileNoFollow(relativePath: relativePath, inside: repoRoot, maxBytes: maxFileBytes),
              !data.prefix(1024).contains(0)
        else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    internal static func readRegularFileNoFollow(relativePath: String, inside repoRoot: String, maxBytes: Int) -> Data? {
        guard let fileURL = try? DiffViewerLauncher.validateRelativePath(relativePath, inside: repoRoot) else {
            return nil
        }
        let fileDescriptor = open(fileURL.path, O_RDONLY | O_NOFOLLOW)
        guard fileDescriptor >= 0 else { return nil }
        defer { _ = close(fileDescriptor) }

        var fileStat = stat()
        guard fstat(fileDescriptor, &fileStat) == 0,
              (fileStat.st_mode & S_IFMT) == S_IFREG,
              fileStat.st_size > 0,
              fileStat.st_size <= off_t(maxBytes)
        else { return nil }

        return readExactRegularFileBytes(fileDescriptor: fileDescriptor, expectedLength: Int(fileStat.st_size))
    }

    internal static func containsWholeWord(_ haystack: String, word: String) -> Bool {
        var searchRange = haystack.startIndex..<haystack.endIndex
        while let matchRange = haystack.range(of: word, range: searchRange) {
            let isLeftBoundary = matchRange.lowerBound == haystack.startIndex
                || !isIdentifierChar(haystack[haystack.index(before: matchRange.lowerBound)])
            let isRightBoundary = matchRange.upperBound == haystack.endIndex
                || !isIdentifierChar(haystack[matchRange.upperBound])
            if isLeftBoundary && isRightBoundary {
                return true
            }
            searchRange = matchRange.upperBound..<haystack.endIndex
        }
        return false
    }

    internal static func isPureASCIIIdentifier(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.allSatisfy { isASCIIIdentByte($0) }
    }

    internal static func extractPresentASCIIIdentifiers(in bytes: [UInt8], filter: Set<String>) -> Set<String> {
        guard !filter.isEmpty, !bytes.isEmpty else { return [] }
        var minLength = Int.max
        var maxLength = 0
        var firstByteMask = Array(repeating: false, count: 128)
        for word in filter {
            let byteCount = word.utf8.count
            minLength = min(minLength, byteCount)
            maxLength = max(maxLength, byteCount)
            if let firstByte = word.utf8.first, firstByte < 128 {
                firstByteMask[Int(firstByte)] = true
            }
        }

        var foundIdentifiers: Set<String> = []
        let totalBytes = bytes.count
        var index = 0
        while index < totalBytes {
            if !isASCIIIdentByte(bytes[index]) {
                index += 1
                continue
            }
            let tokenStart = index
            index += 1
            while index < totalBytes && isASCIIIdentByte(bytes[index]) {
                index += 1
            }
            if tokenStart > 0 && bytes[tokenStart - 1] >= 0x80 { continue }
            if index < totalBytes && bytes[index] >= 0x80 { continue }
            let tokenLength = index - tokenStart
            guard tokenLength >= minLength, tokenLength <= maxLength else { continue }
            let firstByte = bytes[tokenStart]
            guard firstByte < 128 && firstByteMask[Int(firstByte)] else { continue }
            let candidateWord = String(decoding: bytes[tokenStart..<index], as: UTF8.self)
            if filter.contains(candidateWord) {
                foundIdentifiers.insert(candidateWord)
                if foundIdentifiers.count == filter.count { break }
            }
        }
        return foundIdentifiers
    }

    internal static func containsUTF8Bytes(_ haystack: [UInt8], needle: [UInt8]) -> Bool {
        let needleLength = needle.count
        let haystackLength = haystack.count
        guard needleLength > 0, needleLength <= haystackLength else { return false }
        let firstByte = needle[0]
        let lastOffset = needleLength - 1
        let lastByte = needle[lastOffset]
        let maxStartIndex = haystackLength - needleLength
        var startIndex = 0
        while startIndex <= maxStartIndex {
            if haystack[startIndex] == firstByte && haystack[startIndex + lastOffset] == lastByte {
                var offset = 1
                while offset < lastOffset && haystack[startIndex + offset] == needle[offset] {
                    offset += 1
                }
                if offset >= lastOffset {
                    return true
                }
            }
            startIndex += 1
        }
        return false
    }

    private static func readExactRegularFileBytes(fileDescriptor: Int32, expectedLength: Int) -> Data? {
        var buffer = Data(count: expectedLength)
        let bytesRead = buffer.withUnsafeMutableBytes { rawBuffer -> Int in
            guard let basePointer = rawBuffer.baseAddress else { return -1 }
            return readLoopIntoPointer(fileDescriptor: fileDescriptor, basePointer: basePointer, expectedLength: expectedLength)
        }
        guard bytesRead >= 0 else { return nil }
        if bytesRead < expectedLength {
            buffer.removeSubrange(bytesRead..<expectedLength)
        }
        return buffer
    }

    private static func readLoopIntoPointer(
        fileDescriptor: Int32,
        basePointer: UnsafeMutableRawPointer,
        expectedLength: Int
    ) -> Int {
        var totalBytesRead = 0
        while totalBytesRead < expectedLength {
            let chunkCount = read(fileDescriptor, basePointer.advanced(by: totalBytesRead), expectedLength - totalBytesRead)
            if chunkCount < 0 {
                if errno == EINTR { continue }
                return -1
            }
            if chunkCount == 0 { break }
            totalBytesRead += chunkCount
        }
        return totalBytesRead
    }

    private static func isIdentifierChar(_ character: Character) -> Bool {
        character.isLetter || character.isNumber || character == "_"
    }

    private static func isASCIIIdentByte(_ byte: UInt8) -> Bool {
        (byte >= 0x41 && byte <= 0x5A)
            || (byte >= 0x61 && byte <= 0x7A)
            || (byte >= 0x30 && byte <= 0x39)
            || byte == 0x5F
    }
}
