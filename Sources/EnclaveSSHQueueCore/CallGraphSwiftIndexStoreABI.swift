// ---
// title: CallGraphSwiftIndexStoreABI
// description: Apple CommandLineTools libIndexStore.dylib 동적 로딩(dlopen) C ABI 바인딩 래퍼
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 서드파티 SwiftPM 의존성 0개 원칙을 유지하면서 Swift 6 컴파일러가 생성한
//   .build IndexStore(v5)의 USR·호출·오버라이드 메타데이터를 직접 읽기 위해 C ABI 바인딩을 분리한다.
// [동작] dlopen/dlsym으로 libIndexStore.dylib 함수 포인터를 적재하고 유닛·레코드·출현·관계 순회 헬퍼를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 Swift IndexStore 테스트로 검증한다.
// [한계] macOS CommandLineTools 또는 Xcode에 libIndexStore.dylib가 설치된 환경에서만 활성화된다.

import Darwin
import Foundation

internal typealias IndexStoreStringRef = iovec

private extension iovec {
    var indexStoreStringValue: String {
        guard let base = iov_base, iov_len > 0 else { return "" }
        let buffer = UnsafeRawBufferPointer(start: base, count: iov_len)
        return String(decoding: buffer, as: UTF8.self)
    }
}

internal enum IndexStoreRoleMask {
    static let declaration: UInt64 = 1 << 0
    static let definition: UInt64 = 1 << 1
    static let reference: UInt64 = 1 << 2
    static let call: UInt64 = 1 << 5
    static let implicit: UInt64 = 1 << 8
    static let relationOverrideOf: UInt64 = 1 << 11
    static let relationCalledBy: UInt64 = 1 << 13
    static let relationContainedBy: UInt64 = 1 << 16
    static let unitDependencyRecordKind: Int32 = 2
    static let parameterSymbolKind: Int32 = 25
}

internal struct IndexStoreUnitRecordDependency {
    let filePath: String
    let recordName: String
}

internal struct IndexStoreOccurrenceRelation {
    let roles: UInt64
    let symbolName: String
    let symbolUSR: String
}

internal struct IndexStoreOccurrenceInfo {
    let symbolName: String
    let symbolUSR: String
    let symbolKind: Int32
    let symbolSubkind: Int32
    let roles: UInt64
    let line: Int
    let relations: [IndexStoreOccurrenceRelation]
}

internal final class SwiftIndexStoreLibrary {
    typealias ErrorPtr = UnsafeMutableRawPointer?
    typealias StoreCreateFn = @convention(c) (UnsafePointer<CChar>, UnsafeMutablePointer<ErrorPtr>?) -> UnsafeMutableRawPointer?
    typealias StoreDisposeFn = @convention(c) (UnsafeMutableRawPointer?) -> Void
    typealias ErrorDisposeFn = @convention(c) (UnsafeMutableRawPointer?) -> Void
    typealias UnitsApplyFn = @convention(c) (
        UnsafeMutableRawPointer?,
        UInt32,
        UnsafeMutableRawPointer?,
        @convention(c) (UnsafeMutableRawPointer?, IndexStoreStringRef) -> Bool
    ) -> Bool
    typealias UnitReaderCreateFn = @convention(c) (
        UnsafeMutableRawPointer?,
        UnsafePointer<CChar>,
        UnsafeMutablePointer<ErrorPtr>?
    ) -> UnsafeMutableRawPointer?
    typealias UnitReaderDisposeFn = @convention(c) (UnsafeMutableRawPointer?) -> Void
    typealias UnitIsSystemFn = @convention(c) (UnsafeMutableRawPointer?) -> Bool
    typealias UnitModTimeFn = @convention(c) (
        UnsafeMutableRawPointer?,
        UnsafeMutablePointer<Int64>?,
        UnsafeMutablePointer<Int64>?
    ) -> Void
    typealias UnitDepsApplyFn = @convention(c) (
        UnsafeMutableRawPointer?,
        UnsafeMutableRawPointer?,
        @convention(c) (UnsafeMutableRawPointer?, UnsafeMutableRawPointer?) -> Bool
    ) -> Bool
    typealias UnitDepKindFn = @convention(c) (UnsafeMutableRawPointer?) -> Int32
    typealias UnitDepIsSystemFn = @convention(c) (UnsafeMutableRawPointer?) -> Bool
    typealias UnitDepStrFn = @convention(c) (UnsafeMutableRawPointer?) -> IndexStoreStringRef
    typealias RecordReaderCreateFn = @convention(c) (
        UnsafeMutableRawPointer?,
        UnsafePointer<CChar>,
        UnsafeMutablePointer<ErrorPtr>?
    ) -> UnsafeMutableRawPointer?
    typealias RecordReaderDisposeFn = @convention(c) (UnsafeMutableRawPointer?) -> Void
    typealias RecordOccurrencesApplyFn = @convention(c) (
        UnsafeMutableRawPointer?,
        UnsafeMutableRawPointer?,
        @convention(c) (UnsafeMutableRawPointer?, UnsafeMutableRawPointer?) -> Bool
    ) -> Bool
    typealias OccurrenceSymbolFn = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    typealias OccurrenceRolesFn = @convention(c) (UnsafeMutableRawPointer?) -> UInt64
    typealias OccurrenceLineColFn = @convention(c) (
        UnsafeMutableRawPointer?,
        UnsafeMutablePointer<UInt32>?,
        UnsafeMutablePointer<UInt32>?
    ) -> Void
    typealias OccurrenceRelationsApplyFn = @convention(c) (
        UnsafeMutableRawPointer?,
        UnsafeMutableRawPointer?,
        @convention(c) (UnsafeMutableRawPointer?, UnsafeMutableRawPointer?) -> Bool
    ) -> Bool
    typealias SymbolStrFn = @convention(c) (UnsafeMutableRawPointer?) -> IndexStoreStringRef
    typealias SymbolKindFn = @convention(c) (UnsafeMutableRawPointer?) -> Int32
    typealias RelationRolesFn = @convention(c) (UnsafeMutableRawPointer?) -> UInt64
    typealias RelationSymbolFn = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?

    private static let candidateDylibPaths = [
        "/Library/Developer/CommandLineTools/usr/lib/libIndexStore.dylib",
        "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/libIndexStore.dylib",
    ]

    private let handle: UnsafeMutableRawPointer
    let storeCreate: StoreCreateFn
    let storeDispose: StoreDisposeFn
    let errorDispose: ErrorDisposeFn
    let storeUnitsApply: UnitsApplyFn
    let unitReaderCreate: UnitReaderCreateFn
    let unitReaderDispose: UnitReaderDisposeFn
    let unitIsSystem: UnitIsSystemFn
    let unitModTime: UnitModTimeFn
    let unitDepsApply: UnitDepsApplyFn
    let unitDepKind: UnitDepKindFn
    let unitDepIsSystem: UnitDepIsSystemFn
    let unitDepFilePath: UnitDepStrFn
    let unitDepName: UnitDepStrFn
    let recordReaderCreate: RecordReaderCreateFn
    let recordReaderDispose: RecordReaderDisposeFn
    let recordOccurrencesApply: RecordOccurrencesApplyFn
    let occurrenceSymbol: OccurrenceSymbolFn
    let occurrenceRoles: OccurrenceRolesFn
    let occurrenceLineCol: OccurrenceLineColFn
    let occurrenceRelationsApply: OccurrenceRelationsApplyFn
    let symbolName: SymbolStrFn
    let symbolUSR: SymbolStrFn
    let symbolKind: SymbolKindFn
    let symbolSubkind: SymbolKindFn
    let relationRoles: RelationRolesFn
    let relationSymbol: RelationSymbolFn

    static func resolveAvailableLibraryPath() -> String? {
        for candidate in candidateDylibPaths where FileManager.default.fileExists(atPath: candidate) {
            return candidate
        }
        return nil
    }

    init?() {
        guard let libraryPath = Self.resolveAvailableLibraryPath(),
              let openedHandle = dlopen(libraryPath, RTLD_LAZY | RTLD_LOCAL)
        else { return nil }

        guard let storeCreate: StoreCreateFn = Self.loadSymbol(openedHandle, "indexstore_store_create"),
              let storeDispose: StoreDisposeFn = Self.loadSymbol(openedHandle, "indexstore_store_dispose"),
              let errorDispose: ErrorDisposeFn = Self.loadSymbol(openedHandle, "indexstore_error_dispose"),
              let storeUnitsApply: UnitsApplyFn = Self.loadSymbol(openedHandle, "indexstore_store_units_apply_f"),
              let unitReaderCreate: UnitReaderCreateFn = Self.loadSymbol(openedHandle, "indexstore_unit_reader_create"),
              let unitReaderDispose: UnitReaderDisposeFn = Self.loadSymbol(openedHandle, "indexstore_unit_reader_dispose"),
              let unitIsSystem: UnitIsSystemFn = Self.loadSymbol(openedHandle, "indexstore_unit_reader_is_system_unit"),
              let unitModTime: UnitModTimeFn = Self.loadSymbol(openedHandle, "indexstore_unit_reader_get_modification_time"),
              let unitDepsApply: UnitDepsApplyFn = Self.loadSymbol(openedHandle, "indexstore_unit_reader_dependencies_apply_f"),
              let unitDepKind: UnitDepKindFn = Self.loadSymbol(openedHandle, "indexstore_unit_dependency_get_kind"),
              let unitDepIsSystem: UnitDepIsSystemFn = Self.loadSymbol(openedHandle, "indexstore_unit_dependency_is_system"),
              let unitDepFilePath: UnitDepStrFn = Self.loadSymbol(openedHandle, "indexstore_unit_dependency_get_filepath"),
              let unitDepName: UnitDepStrFn = Self.loadSymbol(openedHandle, "indexstore_unit_dependency_get_name"),
              let recordReaderCreate: RecordReaderCreateFn = Self.loadSymbol(openedHandle, "indexstore_record_reader_create"),
              let recordReaderDispose: RecordReaderDisposeFn = Self.loadSymbol(openedHandle, "indexstore_record_reader_dispose"),
              let recordOccurrencesApply: RecordOccurrencesApplyFn = Self.loadSymbol(openedHandle, "indexstore_record_reader_occurrences_apply_f"),
              let occurrenceSymbol: OccurrenceSymbolFn = Self.loadSymbol(openedHandle, "indexstore_occurrence_get_symbol"),
              let occurrenceRoles: OccurrenceRolesFn = Self.loadSymbol(openedHandle, "indexstore_occurrence_get_roles"),
              let occurrenceLineCol: OccurrenceLineColFn = Self.loadSymbol(openedHandle, "indexstore_occurrence_get_line_col"),
              let occurrenceRelationsApply: OccurrenceRelationsApplyFn = Self.loadSymbol(openedHandle, "indexstore_occurrence_relations_apply_f"),
              let symbolName: SymbolStrFn = Self.loadSymbol(openedHandle, "indexstore_symbol_get_name"),
              let symbolUSR: SymbolStrFn = Self.loadSymbol(openedHandle, "indexstore_symbol_get_usr"),
              let symbolKind: SymbolKindFn = Self.loadSymbol(openedHandle, "indexstore_symbol_get_kind"),
              let symbolSubkind: SymbolKindFn = Self.loadSymbol(openedHandle, "indexstore_symbol_get_subkind"),
              let relationRoles: RelationRolesFn = Self.loadSymbol(openedHandle, "indexstore_symbol_relation_get_roles"),
              let relationSymbol: RelationSymbolFn = Self.loadSymbol(openedHandle, "indexstore_symbol_relation_get_symbol")
        else {
            dlclose(openedHandle)
            return nil
        }

        self.handle = openedHandle
        self.storeCreate = storeCreate
        self.storeDispose = storeDispose
        self.errorDispose = errorDispose
        self.storeUnitsApply = storeUnitsApply
        self.unitReaderCreate = unitReaderCreate
        self.unitReaderDispose = unitReaderDispose
        self.unitIsSystem = unitIsSystem
        self.unitModTime = unitModTime
        self.unitDepsApply = unitDepsApply
        self.unitDepKind = unitDepKind
        self.unitDepIsSystem = unitDepIsSystem
        self.unitDepFilePath = unitDepFilePath
        self.unitDepName = unitDepName
        self.recordReaderCreate = recordReaderCreate
        self.recordReaderDispose = recordReaderDispose
        self.recordOccurrencesApply = recordOccurrencesApply
        self.occurrenceSymbol = occurrenceSymbol
        self.occurrenceRoles = occurrenceRoles
        self.occurrenceLineCol = occurrenceLineCol
        self.occurrenceRelationsApply = occurrenceRelationsApply
        self.symbolName = symbolName
        self.symbolUSR = symbolUSR
        self.symbolKind = symbolKind
        self.symbolSubkind = symbolSubkind
        self.relationRoles = relationRoles
        self.relationSymbol = relationSymbol
    }

    deinit {
        dlclose(handle)
    }

    private static func loadSymbol<T>(_ handle: UnsafeMutableRawPointer, _ name: String) -> T? {
        guard let rawSymbol = dlsym(handle, name) else { return nil }
        return unsafeBitCast(rawSymbol, to: T.self)
    }

    func openStore(atPath storePath: String) -> UnsafeMutableRawPointer? {
        var errorPtr: ErrorPtr = nil
        let store = storePath.withCString { storeCreate($0, &errorPtr) }
        if let errorPtr {
            errorDispose(errorPtr)
        }
        return store
    }

    func listUnits(in store: UnsafeMutableRawPointer) -> [String] {
        final class Collector {
            var units: [String] = []
        }
        let collector = Collector()
        let contextPtr = Unmanaged.passUnretained(collector).toOpaque()
        _ = storeUnitsApply(store, 0, contextPtr) { rawContext, nameRef in
            guard let rawContext else { return false }
            let target = Unmanaged<Collector>.fromOpaque(rawContext).takeUnretainedValue()
            let unitName = nameRef.indexStoreStringValue
            if !unitName.isEmpty {
                target.units.append(unitName)
            }
            return true
        }
        return collector.units
    }

    func readUnitRecordDependencies(
        in store: UnsafeMutableRawPointer,
        unitName: String
    ) -> (mtimeSeconds: Int64, dependencies: [IndexStoreUnitRecordDependency])? {
        var errorPtr: ErrorPtr = nil
        guard let reader = unitName.withCString({ unitReaderCreate(store, $0, &errorPtr) }) else {
            if let errorPtr { errorDispose(errorPtr) }
            return nil
        }
        defer { unitReaderDispose(reader) }
        if let errorPtr { errorDispose(errorPtr) }
        guard !unitIsSystem(reader) else { return nil }

        var seconds: Int64 = 0
        var nanoseconds: Int64 = 0
        unitModTime(reader, &seconds, &nanoseconds)

        final class Collector {
            let api: SwiftIndexStoreLibrary
            var dependencies: [IndexStoreUnitRecordDependency] = []
            init(api: SwiftIndexStoreLibrary) { self.api = api }
        }
        let collector = Collector(api: self)
        let contextPtr = Unmanaged.passUnretained(collector).toOpaque()
        _ = unitDepsApply(reader, contextPtr) { rawContext, depPtr in
            guard let rawContext, let depPtr else { return true }
            let target = Unmanaged<Collector>.fromOpaque(rawContext).takeUnretainedValue()
            guard !target.api.unitDepIsSystem(depPtr),
                  target.api.unitDepKind(depPtr) == IndexStoreRoleMask.unitDependencyRecordKind
            else { return true }
            let filePath = target.api.unitDepFilePath(depPtr).indexStoreStringValue
            let recordName = target.api.unitDepName(depPtr).indexStoreStringValue
            if !filePath.isEmpty && !recordName.isEmpty {
                target.dependencies.append(IndexStoreUnitRecordDependency(filePath: filePath, recordName: recordName))
            }
            return true
        }
        return (seconds, collector.dependencies)
    }

    func readRecordOccurrences(
        in store: UnsafeMutableRawPointer,
        recordName: String
    ) -> [IndexStoreOccurrenceInfo] {
        var errorPtr: ErrorPtr = nil
        guard let reader = recordName.withCString({ recordReaderCreate(store, $0, &errorPtr) }) else {
            if let errorPtr { errorDispose(errorPtr) }
            return []
        }
        defer { recordReaderDispose(reader) }
        if let errorPtr { errorDispose(errorPtr) }

        final class Collector {
            let api: SwiftIndexStoreLibrary
            var occurrences: [IndexStoreOccurrenceInfo] = []
            init(api: SwiftIndexStoreLibrary) { self.api = api }
        }
        let collector = Collector(api: self)
        let contextPtr = Unmanaged.passUnretained(collector).toOpaque()
        _ = recordOccurrencesApply(reader, contextPtr) { rawContext, occPtr in
            guard let rawContext, let occPtr else { return true }
            let target = Unmanaged<Collector>.fromOpaque(rawContext).takeUnretainedValue()
            let api = target.api
            guard let symPtr = api.occurrenceSymbol(occPtr) else { return true }
            let roles = api.occurrenceRoles(occPtr)
            var line: UInt32 = 0
            var column: UInt32 = 0
            api.occurrenceLineCol(occPtr, &line, &column)
            let relations = api.readRelations(of: occPtr)
            target.occurrences.append(
                IndexStoreOccurrenceInfo(
                    symbolName: api.symbolName(symPtr).indexStoreStringValue,
                    symbolUSR: api.symbolUSR(symPtr).indexStoreStringValue,
                    symbolKind: api.symbolKind(symPtr),
                    symbolSubkind: api.symbolSubkind(symPtr),
                    roles: roles,
                    line: Int(line),
                    relations: relations
                )
            )
            return true
        }
        return collector.occurrences
    }

    private func readRelations(of occurrencePtr: UnsafeMutableRawPointer) -> [IndexStoreOccurrenceRelation] {
        final class Collector {
            let api: SwiftIndexStoreLibrary
            var relations: [IndexStoreOccurrenceRelation] = []
            init(api: SwiftIndexStoreLibrary) { self.api = api }
        }
        let collector = Collector(api: self)
        let contextPtr = Unmanaged.passUnretained(collector).toOpaque()
        _ = occurrenceRelationsApply(occurrencePtr, contextPtr) { rawContext, relPtr in
            guard let rawContext, let relPtr else { return true }
            let target = Unmanaged<Collector>.fromOpaque(rawContext).takeUnretainedValue()
            let api = target.api
            guard let relSymPtr = api.relationSymbol(relPtr) else { return true }
            target.relations.append(
                IndexStoreOccurrenceRelation(
                    roles: api.relationRoles(relPtr),
                    symbolName: api.symbolName(relSymPtr).indexStoreStringValue,
                    symbolUSR: api.symbolUSR(relSymPtr).indexStoreStringValue
                )
            )
            return true
        }
        return collector.relations
    }
}
