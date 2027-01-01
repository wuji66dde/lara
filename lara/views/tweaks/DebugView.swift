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
        var buf = [UInt8](repeating: 0, count: cap)
        let r: Int32 = buf.withUnsafeMutableBufferPointer { p in
            dbg_mem_read(addr, p.baseAddress, UInt32(cap))
        }
        if r != 0 {
            memDump = "读取失败 错误码 \(r)"
            return
        }
        var s = ""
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
        memDump = s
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
        wrData = (r == 0) ? String(format: "写入成功 -> %08x", v) : "写入失败 错误码 \(r)"
    }

    private func addBp() {
        guard let addr = parseHex(bpAddr) else { bpAddr = "地址无效"; return }
        let r = dbg_bp_add(addr)
        if r >= 0 { refreshBps() } else { bpAddr = "添加失败 错误码 \(r)" }
    }
}
