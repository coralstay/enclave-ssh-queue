// ---
// title: PeerProcessInspector
// description: macOS 유닉스 도메인 소켓 피어 PID·실행 파일 경로·부모 프로세스 이름 조회 유틸리티
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] 대기열 UI에서 사용자가 마우스로 승인할 때 어떤 프로그램(ssh, ssh-keygen, git 등)이 서명을 요청했는지
//   운영체제 커널이 확인한 피어 PID 기반으로 신뢰성 있게 표시해야 한다.
// [동작] getsockopt(SOL_LOCAL, LOCAL_PEERPID)로 피어 PID를 얻고 proc_pidpath·proc_pidinfo(PROC_PIDTBSDINFO)로 실행명과 부모명을 조회한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 실제 유닉스 소켓 통합 테스트에서 현재 테스트 프로세스 PID·이름이 추출됨을 검증한다.
// [한계] 샌드박스나 타 사용자 프로세스에 대한 proc_pidpath가 거부되면 실패하지 않고 PID만 표시하는 안전 폴백을 사용한다.

import Darwin
import Foundation

public enum PeerProcessInspector {
    private static let solLocal: Int32 = 0
    private static let localPeerPID: Int32 = 0x002
    private static let maxPathSize = 4096

    public static func inspect(socketFD: Int32) -> PeerProcessInfo {
        var pid: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        let rc = getsockopt(socketFD, solLocal, localPeerPID, &pid, &length)
        guard rc == 0, pid > 0 else {
            return PeerProcessInfo(
                pid: -1,
                executableName: "unknown",
                executablePath: "",
                parentSummary: ""
            )
        }

        let execPath = executablePath(for: pid)
        let execName = execPath.isEmpty
            ? "pid-\(pid)"
            : URL(fileURLWithPath: execPath).lastPathComponent

        var parentSummary = ""
        if let ppid = parentPID(of: pid), ppid > 1 {
            let parentPath = executablePath(for: ppid)
            if !parentPath.isEmpty {
                let parentName = URL(fileURLWithPath: parentPath).lastPathComponent
                parentSummary = "\(parentName) (PID \(ppid))"
            } else {
                parentSummary = "PID \(ppid)"
            }
        }

        return PeerProcessInfo(
            pid: pid,
            executableName: execName,
            executablePath: execPath,
            parentSummary: parentSummary
        )
    }

    private static func executablePath(for pid: pid_t) -> String {
        var buffer = [CChar](repeating: 0, count: maxPathSize)
        let result = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard result > 0 else { return "" }
        let validBytes = buffer.prefix(Int(result)).map { UInt8(bitPattern: $0) }
        return String(decoding: validBytes, as: UTF8.self)
    }

    private static func parentPID(of pid: pid_t) -> pid_t? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let result = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard result == size else { return nil }
        return pid_t(info.pbi_ppid)
    }
}
