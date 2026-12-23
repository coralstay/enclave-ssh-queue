// ---
// title: ApprovalSlicePlanner
// description: 디렉토리 군집 기반 3~5파일 균등 분할 승인 계획 생성 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] ApprovalSlicePolicy의 균등 분할 알고리즘(대형 클러스터 균분·소형 1~2파일 묶음·생성물 배치)을
//   별도 확장 파일로 분리해 중첩 깊이를 평탄화하고 분할 불변식을 독립적으로 유지한다.
// [동작] 수정 파일을 디렉토리 군집으로 묶어 6→3+3·7→4+3·11→4+4+3으로 균등 분할하고 생성물 파일을 배치한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 균등 분할·누락 0건 테스트로 검증한다.
// [한계] 파일 경로 군집 기반 정적 분할이며 함수 호출 그래프 기반 자동 재구성은 수행하지 않는다.

import Foundation

extension ApprovalSlicePolicy {
    private struct ClusterBucket {
        var label: String
        var files: [String]
        var humanCount: Int
    }

    /// Partitions modified files into deterministic, balanced 3~5 file reviewable slices grouped by directory cluster.
    /// Guarantees: (1) 6 -> 3+3, 7 -> 4+3, 11 -> 4+4+3 balanced splitting; (2) tiny interleaved 1~2 file clusters pack
    /// cleanly together; (3) generated files are capped per bucket; (4) every file appears in exactly one slice.
    public static func suggestSplitPlan(
        modifiedFiles: [String],
        impacts _: [BlastRadiusFileImpact] = [],
        workName: String,
        maxFilesPerSlice: Int = defaultMaxModifiedFiles
    ) -> [SplitSliceBucket] {
        let limit = max(1, maxFilesPerSlice)
        let uniqueFiles = Array(Set(modifiedFiles.filter { !$0.isEmpty })).sorted()
        guard !uniqueFiles.isEmpty else { return [] }

        let trimmedWorkName = workName.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanWorkName = trimmedWorkName.isEmpty ? defaultWorkName : trimmedWorkName
        let humanFiles = uniqueFiles.filter { !isGeneratedPath($0) }
        let generatedFiles = uniqueFiles.filter { isGeneratedPath($0) }

        let minTarget = min(recommendedMinModifiedFiles, limit)
        let (standaloneBuckets, smallClusters) = partitionHumanClusters(
            humanFiles: humanFiles,
            limit: limit,
            minTarget: minTarget
        )

        var rawBuckets = standaloneBuckets
        mergeOrPackSmallClusters(smallClusters, into: &rawBuckets, limit: limit, minTarget: minTarget)
        attachGeneratedFiles(generatedFiles, into: &rawBuckets)

        let orderedBuckets = rawBuckets.sorted { lhs, rhs in
            if (lhs.humanCount == 0) != (rhs.humanCount == 0) {
                return lhs.humanCount > rhs.humanCount
            }
            if lhs.label != rhs.label {
                return lhs.label < rhs.label
            }
            return (lhs.files.first ?? "") < (rhs.files.first ?? "")
        }

        let totalSlices = orderedBuckets.count
        return orderedBuckets.enumerated().map { index, bucket in
            SplitSliceBucket(
                workName: cleanWorkName,
                stepIndex: index + 1,
                stepTotal: totalSlices,
                clusterLabel: bucket.label,
                files: bucket.files
            )
        }
    }

    private static func partitionHumanClusters(
        humanFiles: [String],
        limit: Int,
        minTarget: Int
    ) -> (standalone: [ClusterBucket], small: [ClusterBucket]) {
        var groupedHuman: [String: [String]] = [:]
        for file in humanFiles {
            groupedHuman[moduleClusterKey(for: file), default: []].append(file)
        }

        var standalone: [ClusterBucket] = []
        var smallClusters: [ClusterBucket] = []

        for key in groupedHuman.keys.sorted() {
            let files = (groupedHuman[key] ?? []).sorted()
            guard !files.isEmpty else { continue }
            let chunks = splitEvenly(files, maxPerChunk: limit)
            for chunk in chunks {
                let bucket = ClusterBucket(label: key, files: chunk, humanCount: chunk.count)
                if chunk.count >= minTarget {
                    standalone.append(bucket)
                } else {
                    smallClusters.append(bucket)
                }
            }
        }
        return (standalone, smallClusters)
    }

    private static func splitEvenly(_ files: [String], maxPerChunk: Int) -> [[String]] {
        guard files.count > maxPerChunk else { return [files] }
        let chunkCount = (files.count + maxPerChunk - 1) / maxPerChunk
        let baseSize = files.count / chunkCount
        let remainder = files.count % chunkCount
        var chunks: [[String]] = []
        var cursor = 0
        for index in 0..<chunkCount {
            let chunkSize = baseSize + (index < remainder ? 1 : 0)
            chunks.append(Array(files[cursor..<(cursor + chunkSize)]))
            cursor += chunkSize
        }
        return chunks
    }

    private static func mergeOrPackSmallClusters(
        _ smallClusters: [ClusterBucket],
        into rawBuckets: inout [ClusterBucket],
        limit: Int,
        minTarget: Int
    ) {
        let totalSmallCount = smallClusters.reduce(0) { $0 + $1.humanCount }
        guard totalSmallCount > 0 else { return }

        if totalSmallCount < minTarget,
           let targetIndex = bestMergeIndex(for: smallClusters, into: rawBuckets, limit: limit)
        {
            for cluster in smallClusters {
                rawBuckets[targetIndex].files.append(contentsOf: cluster.files)
                rawBuckets[targetIndex].humanCount += cluster.humanCount
                if !rawBuckets[targetIndex].label.contains(cluster.label) {
                    rawBuckets[targetIndex].label += " + \(cluster.label)"
                }
            }
            rawBuckets[targetIndex].files.sort()
            return
        }

        rawBuckets.append(contentsOf: packSmallClustersEvenly(smallClusters, totalSmallCount: totalSmallCount, limit: limit))
    }

    private static func packSmallClustersEvenly(
        _ smallClusters: [ClusterBucket],
        totalSmallCount: Int,
        limit: Int
    ) -> [ClusterBucket] {
        let bucketCount = (totalSmallCount + limit - 1) / limit
        let baseTarget = totalSmallCount / bucketCount
        let remainder = totalSmallCount % bucketCount
        var packedBuckets: [ClusterBucket] = []
        var currentFiles: [String] = []
        var currentLabels: [String] = []
        var bucketIndex = 0

        for cluster in smallClusters {
            for file in cluster.files {
                let targetCapacity = min(limit, baseTarget + (bucketIndex < remainder ? 1 : 0))
                if !currentFiles.isEmpty && currentFiles.count >= targetCapacity && bucketIndex < bucketCount - 1 {
                    let combinedLabel = currentLabels.joined(separator: " + ")
                    packedBuckets.append(
                        ClusterBucket(label: combinedLabel, files: currentFiles.sorted(), humanCount: currentFiles.count)
                    )
                    currentFiles = []
                    currentLabels = []
                    bucketIndex += 1
                }
                currentFiles.append(file)
                if !currentLabels.contains(cluster.label) {
                    currentLabels.append(cluster.label)
                }
            }
        }
        if !currentFiles.isEmpty {
            let combinedLabel = currentLabels.joined(separator: " + ")
            packedBuckets.append(
                ClusterBucket(label: combinedLabel, files: currentFiles.sorted(), humanCount: currentFiles.count)
            )
        }
        return packedBuckets
    }

    private static func attachGeneratedFiles(_ generatedFiles: [String], into rawBuckets: inout [ClusterBucket]) {
        guard !generatedFiles.isEmpty else { return }
        if generatedFiles.count <= 2 && !rawBuckets.isEmpty {
            var remainingGenerated: [String] = []
            for file in generatedFiles {
                let topDirectory = file.split(separator: "/").first.map(String.init) ?? ""
                if let matchIndex = rawBuckets.firstIndex(where: { !topDirectory.isEmpty && $0.label.hasPrefix(topDirectory) }) {
                    rawBuckets[matchIndex].files.append(file)
                    rawBuckets[matchIndex].files.sort()
                } else {
                    remainingGenerated.append(file)
                }
            }
            if !remainingGenerated.isEmpty {
                rawBuckets[rawBuckets.count - 1].files.append(contentsOf: remainingGenerated)
                rawBuckets[rawBuckets.count - 1].files.sort()
            }
            return
        }

        var cursor = 0
        while cursor < generatedFiles.count {
            let end = min(generatedFiles.count, cursor + maxGeneratedFilesPerSlice)
            let chunk = Array(generatedFiles[cursor..<end])
            rawBuckets.append(ClusterBucket(label: "generated", files: chunk, humanCount: 0))
            cursor = end
        }
    }

    private static func bestMergeIndex(
        for smallClusters: [ClusterBucket],
        into buckets: [ClusterBucket],
        limit: Int
    ) -> Int? {
        let totalSmallCount = smallClusters.reduce(0) { $0 + $1.humanCount }
        let smallPrefixes = Set(smallClusters.compactMap { $0.label.split(separator: "/").first.map(String.init) })
        var bestIndex: Int?
        var bestScore = -1
        for (index, bucket) in buckets.enumerated() where bucket.humanCount + totalSmallCount <= limit {
            let bucketTop = bucket.label.split(separator: "/").first.map(String.init) ?? ""
            let prefixBonus = smallPrefixes.contains(bucketTop) ? 100 : 0
            let score = prefixBonus + (limit - bucket.humanCount)
            if score > bestScore {
                bestScore = score
                bestIndex = index
            }
        }
        return bestIndex
    }
}
