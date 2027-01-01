//
//  DebugView.swift
//  LARA-DBG 调试器 M1：attach / 线程 / 区间 / 内存读 / 内存写 / 软断点
//

import SwiftUI

struct DebugView: View {
    @State private var pidText: String = ""
    @State private var status: String = "未附加"

    @State private var threads: [String] = []
    @State private var regions: [String] = []
    @State private var showRegions = false

    @State private var memAddr: String = ""
    @State private var memLen: String = "64"
    @State private var memDump: String = ""

    @State private var wrAddr: String = ""
    @State private var wrData: String = ""

    @State private var bpAddr: String = ""
    @State private var bpList: [String] = []

    @State private var searchType: Int = 2
    @State private var searchValue: String = ""
    @State private var searchValue2: String = ""
    @State private var searchCmp: Int = 0
    @State private var searchAlign: Int = 0
    @State private var searchStart: String = ""
    @State private var searchEnd: String = ""
    @State private var searchResults: [String] = []
    @State private var searchInfo: String = ""
    @State private var searchShown: Int = 50
    @State private var modules: [String] = []
    @State private var mcpOn: Bool = false
    @State private var writeInfo: String = ""
    @State private var skippedText: String = ""

    var body: some View {
        Form {
            Section(header: Text("附加进程")) {
                TextField("PID（如 699 = 设置）", text: $pidText)
                    .keyboardType(.numberPad)
                HStack {
                    Button("附加") { doAttach() }
                    Spacer()
                    Button("分离", role: .destructive) { doDetach() }
                        .disabled(dbg_is_attached() == 0)
                }
                Text(status).font(.footnote).foregroundColor(.secondary)
            }

            Section(header: Text("线程 (\(threads.count))")) {
                if threads.isEmpty {
                    Text("未附加").foregroundColor(.secondary)
                } else {
                    ForEach(threads, id: \.self) { t in
                        Text(t).font(.system(.footnote, design: .monospaced))
                    }
                }
                Button("刷新线程") { refreshThreads() }
                    .disabled(dbg_is_attached() == 0)
            }

            Section(header: Text("内存读")) {
                TextField("地址 hex（如 0x102dc0000）", text: $memAddr)
                    .autocapitalization(.none)
                TextField("长度（字节）", text: $memLen)
                    .keyboardType(.numberPad)
                Button("读取") { doRead() }
                    .disabled(dbg_is_attached() == 0)
                if !memDump.isEmpty {
                    ScrollView {
                        Text(memDump)
                            .font(.system(size: 11, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }

            Section(header: Text("内存写（4 字节）")) {
                TextField("地址 hex", text: $wrAddr)
                    .autocapitalization(.none)
                TextField("值 hex 8 位（如 deadbeef）", text: $wrData)
                    .autocapitalization(.none)
                Button("写入") { doWrite() }
                    .disabled(dbg_is_attached() == 0)
                if !writeInfo.isEmpty { Text(writeInfo).font(.footnote) }
            }

            Section(header: Text("软断点（BRK #0）")) {
                TextField("地址 hex", text: $bpAddr)
                    .autocapitalization(.none)
                Button("添加断点") { addBp() }
                    .disabled(dbg_is_attached() == 0)
                Button("刷新断点列表") { refreshBps() }
                ForEach(bpList, id: \.self) { line in
                    Text(line).font(.system(.footnote, design: .monospaced))
                }
                Button("删除全部断点", role: .destructive) {
                    dbg_bp_clear()
                    refreshBps()
                }
                .disabled(dbg_is_attached() == 0)
            }

            Section(header: Text("MCP 服务（TCP/NDJSON，端口 7777）")) {
                HStack {
                    Text(mcpOn ? "运行中" : "已停止")
                        .foregroundColor(mcpOn ? .green : .secondary)
                    Spacer()
                    Text("电脑: lara_mcp.py")
                        .font(.footnote).foregroundColor(.secondary)
                }
                Button(mcpOn ? "停止 MCP 服务" : "启动 MCP 服务") {
                    if mcpOn {
                        dbg_rpc_stop()
                        mcpOn = false
                    } else {
                        _ = dbg_rpc_start(7777)
                        mcpOn = (dbg_rpc_running() != 0)
                    }
                }
            }

            Section(header: Text("搜索内存（GG 风格）")) {
                Picker("类型", selection: $searchType) {
                    Text("i8").tag(0)
                    Text("i16").tag(1)
                    Text("i32").tag(2)
                    Text("i64").tag(3)
                    Text("f32").tag(4)
                    Text("f64").tag(5)
                }
                .pickerStyle(.segmented)
                Picker("比较", selection: $searchCmp) {
                    Text("= EQ").tag(0)
                    Text("!= NE").tag(1)
                    Text("> GT").tag(2)
                    Text("< LT").tag(3)
                    Text(">= GE").tag(4)
                    Text("<= LE").tag(5)
                    Text("BETWEEN").tag(6)
                    Text("RANGE ±δ").tag(7)
                    Text("CHANGED").tag(8)
                    Text("INCREASED").tag(9)
                    Text("DECREASED").tag(10)
                    Text("UNCHANGED").tag(11)
                }
                Picker("对齐", selection: $searchAlign) {
                    Text("1").tag(0)
                    Text("2").tag(2)
                    Text("4").tag(4)
                    Text("8").tag(8)
                }
                .pickerStyle(.segmented)
                TextField("数值", text: $searchValue)
                if searchCmp == 6 || searchCmp == 7 {
                    TextField(searchCmp == 6 ? "第二个值（上限）" : "δ 差值", text: $searchValue2)
                }
                TextField("起始地址 hex（空=全部）", text: $searchStart)
                    .autocapitalization(.none)
                TextField("结束地址 hex（空=全部）", text: $searchEnd)
                    .autocapitalization(.none)
                HStack {
                    Button("首次搜索") { doSearch() }
                    Button("再次筛选") { doSearchNext() }
                }
                .disabled(dbg_is_attached() == 0)
                Text(searchInfo).font(.footnote).foregroundColor(.secondary)
                Text(skippedText).font(.footnote).foregroundColor(.orange)
                ForEach(searchResults, id: \.self) { line in
                    Text(line).font(.system(.footnote, design: .monospaced))
                }
                HStack {
                    Button("显示更多 +50") { searchShown += 50; reloadSearch() }
                    Button("刷新结果") { reloadSearch() }
                }
            }

            Section(header: Text("模块（Mach-O） \(modules.count)")) {
                Button("刷新模块") { refreshModules() }
                    .disabled(dbg_is_attached() == 0)
                ForEach(modules, id: \.self) { line in
                    Text(line).font(.system(.footnote, design: .monospaced))
                }
            }

            Section(header: Text("内存区间（\(regions.count)）")) {
                Toggle("显示区间", isOn: $showRegions)
                if showRegions {
                    ForEach(regions, id: \.self) { line in
                        Text(line).font(.system(.footnote, design: .monospaced))
                    }
                }
                Button("刷新区间") { refreshRegions() }
                    .disabled(dbg_is_attached() == 0)
            }
        }
        .navigationTitle("调试器 DBG")
        .onAppear { mcpOn = dbg_rpc_running() != 0 }
    }

    // MARK: - Actions

    private func parseHex(_ s: String) -> UInt64? {
        var t = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if t.hasPrefix("0x") { t.removeFirst(2) }
        guard !t.isEmpty else { return nil }
        return UInt64(t, radix: 16)
    }

    private func doAttach() {
        guard let pid = Int32(pidText.trimmingCharacters(in: .whitespaces)) else {
            status = "PID 无效"
            return
        }
        let r = dbg_attach_pid(pid)
        if r == 0 {
            status = "已附加 pid \(pid)"
            refreshAll()
        } else {
            status = "附加失败，错误码 \(r)"
        }
    }

    private func doDetach() {
        dbg_detach()
        status = "已分离"
        threads = []; regions = []; memDump = ""; bpList = []
    }

    private func refreshAll() {
        refreshThreads()
        refreshRegions()
        refreshBps()
        refreshModules()
        var skA: Int32 = 0, skB: Int32 = 0, skC: Int32 = 0, skD: Int32 = 0
        dbg_skip_stats(&skA, &skB, &skC, &skD)
        skippedText = "跳过 \(dbg_map_skipped()) 页（submap \(skA) / kobj \(skB) / shared \(skC) / other \(skD)）"
    }

    private func refreshThreads() {
        _ = dbg_thread_list()
        let n = Int(dbg_thread_count())
        var out: [String] = []
        for i in 0..<n {
            let t = dbg_thread_at(Int32(i))
            out.append("#\(i)  " + String(format: "%#llx", t))
        }
        threads = out
    }

    private func refreshRegions() {
        let n = Int(dbg_region_count())
        var out: [String] = []
        for i in 0..<min(n, 120) {
            var s: UInt64 = 0, e: UInt64 = 0
            _ = dbg_region_at(Int32(i), &s, &e)
            out.append(String(format: "%02d  ", i) + String(format: "%#llx - %#llx", s, e) + "  (\((e - s) / 1024) KB)")
        }
        regions = out
    }

    private func refreshBps() {
        var out: [String] = []
        for i in 0..<64 {
            var addr: UInt64 = 0, orig: UInt32 = 0
            var en: Int32 = 0, hits: Int32 = 0
            if dbg_bp_get(Int32(i), &addr, &orig, &en, &hits) == 0 {
                out.append(String(format: "[%d] %#llx  orig=%08x  %@  hits=%d",
                                  i, addr, orig, en != 0 ? "ON" : "off", hits))
            }
        }
        bpList = out
    }

    private func doRead() {
        guard let addr = parseHex(memAddr),
              let len = UInt32(memLen.trimmingCharacters(in: .whitespaces)), len > 0 else {
            memDump = "参数无效"
            return
        }
        let cap = Int(min(len, 65536))
        memDump = "读取中…"
        DispatchQueue.global().async {
            var buf = [UInt8](repeating: 0, count: cap)
            let r: Int32 = buf.withUnsafeMutableBufferPointer { p in
                dbg_mem_read(addr, p.baseAddress, UInt32(cap))
            }
            var s = (r != 0) ? "读取部分失败（不可映射页补 0） 错误码 \(r)\n" : ""
            var i = 0
            while i < cap {
                let lineEnd = min(i + 16, cap)
                var hex = ""
                var asc = ""
                for j in i..<lineEnd {
                    hex += String(format: "%02x ", buf[j])
                    let c = buf[j]
                    asc += (c >= 32 && c < 127) ? String(UnicodeScalar(c)) : "."
                }
                let pad = hex.padding(toLength: 48, withPad: " ", startingAt: 0)
                s += String(format: "%08llx  ", addr + UInt64(i)) + pad + "  " + asc + "\n"
                i += 16
            }
            DispatchQueue.main.async { self.memDump = s }
        }
    }

    private func doWrite() {
        guard let addr = parseHex(wrAddr) else { wrAddr = "地址无效"; return }
        var t = wrData.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if t.hasPrefix("0x") { t.removeFirst(2) }
        while t.count < 8 { t = "0" + t }
        guard t.count == 8, let v = UInt32(t, radix: 16) else { wrData = "值无效(需8位hex)"; return }
        var le = v.littleEndian
        let r: Int32 = withUnsafeBytes(of: &le) { p in
            dbg_mem_write(addr, p.baseAddress, 4)
        }
        writeInfo = (r == 0) ? String(format: "写入成功 -> %08x", v) : "写入失败 错误码 \(r)"
    }

    private func addBp() {
        guard let addr = parseHex(bpAddr) else { bpAddr = "地址无效"; return }
        let r = dbg_bp_add(addr)
        if r >= 0 { refreshBps() } else { bpAddr = "添加失败 错误码 \(r)" }
    }

    private func refreshModules() {
        let n = Int(dbg_module_count())
        var out: [String] = []
        for i in 0..<min(n, 60) {
            var b: UInt64 = 0, s: UInt64 = 0
            _ = dbg_module_at(Int32(i), &b, &s)
            out.append(String(format: "%02d  %#llx  (%llu KB)", i, b, s / 1024))
        }
        modules = out
    }

    private func makeSearchValue() -> (bytes: [UInt8], size: Int)? {
        let s = searchValue.trimmingCharacters(in: .whitespaces)
        switch searchType {
        case 0:
            guard let v = Int8(s) else { return nil }
            return ([UInt8(bitPattern: v)], 1)
        case 1:
            guard let v = Int16(s) else { return nil }
            var le = v.littleEndian
            return (withUnsafeBytes(of: &le) { Array($0) }, 2)
        case 2:
            guard let v = Int32(s) else { return nil }
            var le = v.littleEndian
            return (withUnsafeBytes(of: &le) { Array($0) }, 4)
        case 3:
            guard let v = Int64(s) else { return nil }
            var le = v.littleEndian
            return (withUnsafeBytes(of: &le) { Array($0) }, 8)
        case 4:
            guard let v = Float(s) else { return nil }
            var le = v.bitPattern.littleEndian
            return (withUnsafeBytes(of: &le) { Array($0) }, 4)
        case 5:
            guard let v = Double(s) else { return nil }
            var le = v.bitPattern.littleEndian
            return (withUnsafeBytes(of: &le) { Array($0) }, 8)
        default:
            return nil
        }
    }

    private func makeValue2() -> (bytes: [UInt8], size: Int)? {
        let s = searchValue2.trimmingCharacters(in: .whitespaces)
        switch searchType {
        case 0: guard let v = Int8(s) else { return nil }; return ([UInt8(bitPattern: v)], 1)
        case 1: guard let v = Int16(s) else { return nil }; var le = v.littleEndian; return (withUnsafeBytes(of: &le) { Array($0) }, 2)
        case 2: guard let v = Int32(s) else { return nil }; var le = v.littleEndian; return (withUnsafeBytes(of: &le) { Array($0) }, 4)
        case 3: guard let v = Int64(s) else { return nil }; var le = v.littleEndian; return (withUnsafeBytes(of: &le) { Array($0) }, 8)
        case 4: guard let v = Float(s) else { return nil }; var le = v.bitPattern.littleEndian; return (withUnsafeBytes(of: &le) { Array($0) }, 4)
        case 5: guard let v = Double(s) else { return nil }; var le = v.bitPattern.littleEndian; return (withUnsafeBytes(of: &le) { Array($0) }, 8)
        default: return nil
        }
    }

    private func doSearch() {
        if searchCmp >= 8 {
            searchInfo = "模糊（CHANGED/INCREASED/DECREASED/UNCHANGED）只能用于「再次筛选」"
            return
        }
        guard let (bytes, sz) = makeSearchValue() else { searchInfo = "数值无效"; return }
        var bytes2 = [UInt8](repeating: 0, count: sz)
        if searchCmp == 6 || searchCmp == 7 {
            guard let (b2, s2) = makeValue2(), s2 == sz else { searchInfo = "第二个值无效"; return }
            bytes2 = b2
        }
        let start = parseHex(searchStart) ?? 0
        let end = parseHex(searchEnd) ?? UInt64.max
        searchInfo = "搜索中…"
        DispatchQueue.global().async {
            let r = bytes.withUnsafeBytes { p in
                bytes2.withUnsafeBytes { p2 in
                    dbg_search_start_ex(start, end, Int32(searchType), Int32(searchCmp),
                                        p.baseAddress, p2.baseAddress, Int32(sz), Int32(searchAlign))
                }
            }
            DispatchQueue.main.async {
                if r < 0 { self.searchInfo = "搜索失败 错误码 \(r)" }
                else { self.searchShown = 50; self.reloadSearch() }
            }
        }
    }

    private func reloadSearch() {
        let total = Int(dbg_search_count())
        let n = min(total, searchShown)
        var out: [String] = []
        for i in 0..<n {
            var a: UInt64 = 0
            if dbg_search_get(Int32(i), &a) == 0 { out.append(String(format: "%#llx", a)) }
        }
        searchResults = out
        searchInfo = "结果 \(total) 条（显示 \(n)）"
    }

    private func doSearchNext() {
        var sz = 8
        switch searchType {
        case 0: sz = 1
        case 1: sz = 2
        case 2, 4: sz = 4
        default: sz = 8
        }
        var bytes: [UInt8] = [UInt8](repeating: 0, count: sz)
        if searchCmp < 8 {
            guard let (b, s) = makeSearchValue() else { searchInfo = "数值无效"; return }
            bytes = b; sz = s
        }
        var bytes2 = [UInt8](repeating: 0, count: sz)
        if searchCmp == 6 || searchCmp == 7 {
            guard let (b2, s2) = makeValue2(), s2 == sz else { searchInfo = "第二个值无效"; return }
            bytes2 = b2
        }
        DispatchQueue.global().async {
            let r = bytes.withUnsafeBytes { p in
                bytes2.withUnsafeBytes { p2 in
                    dbg_search_next_ex(Int32(searchType), Int32(searchCmp), p.baseAddress,
                                       p2.baseAddress, Int32(sz), Int32(searchAlign))
                }
            }
            DispatchQueue.main.async {
                if r < 0 { self.searchInfo = "筛选失败 错误码 \(r)" }
                else { self.searchShown = 50; self.reloadSearch() }
            }
        }
    }
}
