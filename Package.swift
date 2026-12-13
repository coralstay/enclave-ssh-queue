// swift-tools-version: 6.0
// ---
// title: Package
// description: enclave-ssh-queue Swift Package Manager 매니페스트 (순수 코어 라이브러리 + macOS 메뉴바 앱/CLI 실행 파일 + 테스트 타깃)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] Apple Secure Enclave 서명과 macOS 메뉴바 대기열 UI를 외부 의존성 없이 단일 Swift 패키지로 빌드하고,
//   프로토콜·대기열 코어를 하드웨어/UI로부터 분리해 결정론적 단위·통합 테스트가 가능하게 한다.
// [동작] EnclaveSSHQueueCore 라이브러리, enclave-ssh-queue 실행 파일, EnclaveSSHQueueCoreTests 테스트 타깃을 선언한다.
// [확인] swift build 및 swift test 로 타깃 컴파일과 테스트 실행을 검증한다.
// [한계] macOS 14 이상 Apple Silicon(또는 T2) 환경의 CryptoKit·LocalAuthentication·AppKit을 대상으로 한다.

import PackageDescription

let package = Package(
    name: "enclave-ssh-queue",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "EnclaveSSHQueueCore",
            targets: ["EnclaveSSHQueueCore"]
        ),
        .executable(
            name: "enclave-ssh-queue",
            targets: ["EnclaveSSHQueueCLI"]
        ),
    ],
    targets: [
        .target(
            name: "EnclaveSSHQueueCore",
            path: "Sources/EnclaveSSHQueueCore"
        ),
        .executableTarget(
            name: "EnclaveSSHQueueCLI",
            dependencies: ["EnclaveSSHQueueCore"],
            path: "Sources/EnclaveSSHQueueCLI"
        ),
        .testTarget(
            name: "EnclaveSSHQueueCoreTests",
            dependencies: ["EnclaveSSHQueueCore"],
            path: "Tests/EnclaveSSHQueueCoreTests"
        ),
    ]
)
