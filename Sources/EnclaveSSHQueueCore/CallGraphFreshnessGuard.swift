// ---
// title: CallGraphFreshnessGuard
// description: Tier 2 컴파일러 산출물(IndexStore·JVM .class)용 TOCTOU 방화벽 및 신선도 검증기
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] Swift IndexStore와 Java 바이트코드 제공자가 동일하게 지켜야 하는 TOCTOU 불변식
//   (스테이지 금지, 불변 Git 블롭과 디스크 파일 바이트 완전 일치, 빌드 산출물 mtime 신선도)을
//   단일 방화벽(Barricade)으로 통합해 중복과 검증 누락을 차단한다.
// [동작] O_NOFOLLOW 정규 파일 읽기, 블롭 일치 검사, 2초 허용 오차 mtime 비교를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 TOCTOU 가드·바이트코드 테스트로 검증한다.
// [한계] 파일 시스템 mtime 해상도(1초)를 감안해 2초 여유를 허용한다.

import Foundation

internal enum CallGraphFreshnessGuard {
    private static let artifactClockSkewGraceSeconds: TimeInterval = 2.0

    internal static func isImmutableCommitHead(_ headRef: String) -> Bool {
        !headRef.isEmpty && headRef != DiffViewerLauncher.stagedHeadSentinel
    }

    internal static func verifiedDiskModificationDate(
        relativePath: String,
        repoRoot: String,
        expectedBlob: String?
    ) -> Date? {
        guard let expectedBlob,
              let diskData = BlastRadiusAnalyzer.readRegularFileNoFollow(
                  relativePath: relativePath,
                  inside: repoRoot,
                  maxBytes: BlastRadiusAnalyzer.maxFileBytes
              ),
              String(decoding: diskData, as: UTF8.self) == expectedBlob
        else { return nil }

        let diskFullPath = URL(fileURLWithPath: repoRoot).appendingPathComponent(relativePath).path
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: diskFullPath),
              let modificationDate = attributes[.modificationDate] as? Date
        else { return nil }
        return modificationDate
    }

    internal static func isArtifactFresh(artifactMtimeSeconds: TimeInterval, sourceModificationDate: Date) -> Bool {
        artifactMtimeSeconds + artifactClockSkewGraceSeconds >= sourceModificationDate.timeIntervalSince1970
    }
}
