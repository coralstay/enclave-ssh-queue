// ---
// title: BlastRadiusRiskClassifier
// description: 불변 수정 파일 경로 기반 결정론적 민감 경로 범주 분류 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] BlastRadiusModels의 데이터 스키마가 400줄을 초과하지 않도록
//   정적 민감 경로(보안·CI·인프라·DB·빌드) 분류 규칙을 전용 확장 파일로 분리한다.
// [동작] 수정 파일 상대 경로 목록을 순회해 보안·인증, CI, 인프라, DB·SQL, 빌드·의존성 태그를 산출한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/IdentityAndReasonContextTests.swift의 민감 경로 분류 테스트로 검증한다.
// [한계] 경로·확장자 기반 정적 규칙이며 파일 내부 콘텐츠 분석은 수행하지 않는다.

import Foundation

extension BlastRadiusReport {
    /// Deterministic risk categories derived strictly from immutable modified file paths (zero LLM).
    public var sensitivePathCategories: [String] {
        guard !modifiedFiles.isEmpty else { return [] }
        var hasSecurity = false
        var hasCI = false
        var hasInfra = false
        var hasDatabase = false
        var hasBuildDependency = false

        for rawPath in modifiedFiles {
            let normalizedPath = rawPath.lowercased()
            let fileName = URL(fileURLWithPath: normalizedPath).lastPathComponent
            hasCI = hasCI || Self.isContinuousIntegrationPath(normalizedPath)
            hasSecurity = hasSecurity || Self.isSecurityPath(normalizedPath, fileName: fileName)
            hasInfra = hasInfra || Self.isInfrastructurePath(normalizedPath, fileName: fileName)
            hasDatabase = hasDatabase || Self.isDatabasePath(normalizedPath, fileName: fileName)
            hasBuildDependency = hasBuildDependency || Self.isBuildDependencyFile(fileName)
        }

        var categories: [String] = []
        if hasSecurity { categories.append("보안·인증") }
        if hasCI { categories.append("CI") }
        if hasInfra { categories.append("인프라") }
        if hasDatabase { categories.append("DB·SQL") }
        if hasBuildDependency { categories.append("빌드·의존성") }
        return categories
    }

    private static func isContinuousIntegrationPath(_ normalizedPath: String) -> Bool {
        normalizedPath.hasPrefix(".github/workflows/")
            || normalizedPath.contains("/.github/workflows/")
            || normalizedPath.hasPrefix("rulesets/")
            || normalizedPath.contains("/rulesets/")
    }

    private static func isSecurityPath(_ normalizedPath: String, fileName: String) -> Bool {
        normalizedPath.contains("security")
            || normalizedPath.contains("auth")
            || normalizedPath.contains("rls")
            || normalizedPath.contains("secret")
            || fileName == ".env"
            || fileName.hasPrefix(".env.")
            || fileName.hasSuffix(".entitlements")
            || fileName.hasSuffix(".pem")
            || fileName.hasSuffix(".key")
    }

    private static func isInfrastructurePath(_ normalizedPath: String, fileName: String) -> Bool {
        normalizedPath.hasPrefix("infra/")
            || normalizedPath.contains("/infra/")
            || normalizedPath.contains("terraform")
            || fileName.hasSuffix(".tf")
            || fileName.hasSuffix(".tfvars")
            || normalizedPath.hasPrefix("helm/")
            || normalizedPath.contains("/helm/")
            || normalizedPath.hasPrefix("k8s/")
            || normalizedPath.contains("/k8s/")
            || fileName == "dockerfile"
            || fileName.hasPrefix("dockerfile.")
            || fileName.hasPrefix("docker-compose")
    }

    private static func isDatabasePath(_ normalizedPath: String, fileName: String) -> Bool {
        fileName.hasSuffix(".sql")
            || normalizedPath.contains("migration")
            || normalizedPath.contains("alembic")
            || normalizedPath.contains("flyway")
    }

    private static func isBuildDependencyFile(_ fileName: String) -> Bool {
        let buildFileNames: Set<String> = [
            "package.swift", "package.json", "package-lock.json", "pyproject.toml",
            "build.gradle", "build.gradle.kts", "pom.xml", "makefile", ".tool-versions",
        ]
        return buildFileNames.contains(fileName)
    }
}
