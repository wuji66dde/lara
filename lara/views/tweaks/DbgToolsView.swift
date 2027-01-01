//
//  DbgToolsView.swift
//  LARA-DBG：反汇编页 + Lua 脚本页（走统一命令总线 dbg_api_exec_json）
//

import SwiftUI

enum DbgBus {
    static func call(_ cmd: String, _ args: [String: Any] = [:]) -> [String: Any] {
        guard let data = try? JSONSerialization.data(withJSONObject: ["cmd": cmd, "args": args]),
              let req = String(data: data, encoding: .utf8),
              let resp = dbg_api_exec_json(req),
              let d = resp.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              let res = obj["result"] as? [String: Any]
        else { return [:] }
        return res
    }
    static func hex(_ v: UInt64) -> String { return String(format: "0x%llx", v) }
}

struct DisasmView: View {
    @State private var addrText = "0x100000000"
    @State private var countText = "32"
    @State private var text = ""
    @State private var status = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                TextField("地址 0x...", text: $addrText)
                    .textFieldStyle(.roundedBorder)
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
                TextField("条数", text: $countText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 60)
                Button("反汇编") { run() }
                    .buttonStyle(.borderedProminent)
            }
            Text(status).font(.footnote).foregroundColor(.secondary)
            ScrollView {
                Text(text)
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
        }
        .padding()
        .navigationTitle("反汇编")
    }

    private func run() {
        let t = addrText.trimmingCharacters(in: .whitespaces)
        guard let a = UInt64(t.hasPrefix("0x") ? String(t.dropFirst(2)) : t, radix: 16) else {
            status = "地址无效"; return
        }
        let n = Int(countText) ?? 32
        let r = DbgBus.call("disasm", ["addr": DbgBus.hex(a), "count": n])
        let err = (r["err"] as? Int) ?? 0
        if err < 0 {
            status = "err \(err)（Capstone 未链接 -1 / 读失败 -4）"
            text = (r["text"] as? String) ?? ""
        } else {
            let got = (r["count"] as? Int) ?? 0
            status = "\(got) 条"
            text = (r["text"] as? String) ?? ""
        }
    }

}

struct LuaConsoleView: View {
    @State private var code = "print('lara-dbg lua', _VERSION)\nprint(gg.getResultCount())"
    @State private var output = ""
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Button("运行") { run() }.buttonStyle(.borderedProminent).disabled(busy)
                Button("清空输出") { output = "" }
                Text(busy ? "运行中…" : "").font(.footnote).foregroundColor(.secondary)
                Spacer()
                Button("示例") { code = Self.samples[(code == Self.samples[0]) ? 1 : 0] }.font(.footnote)
            }
            TextEditor(text: $code)
                .font(.system(.caption, design: .monospaced))
                .autocapitalization(.none)
                .disableAutocorrection(true)
                .frame(minHeight: 120)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.3)))
            Text("输出").font(.caption).foregroundColor(.secondary)
            ScrollView {
                Text(output)
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
        }
        .padding()
        .navigationTitle("Lua 脚本")
    }

    static let samples: [String] = [
        "print('lara-dbg lua', _VERSION)\nprint(gg.getResultCount())",
        """
        -- 读 / 写 / 搜索示例
        local hx = gg.read(0x100000000, 16)
        print(hx)
        print(gg.searchNumber(100, 'i32'))    -- 全地址空间
        local res = gg.getResults(10)
        for i, a in ipairs(res) do print(i, string.format('0x%x', a)) end
        print(gg.nextSearch(100, 'i32', 0))
        print(gg.getResultCount())
        """
    ]

    private func run() {
        busy = true
        let src = code
        DispatchQueue.global(qos: .userInitiated).async {
            let r = DbgBus.call("lua", ["code": src])
            let out = (r["output"] as? String) ?? ""
            let err = (r["err"] as? Int) ?? -1
            DispatchQueue.main.async {
                output = out + (err != 0 ? "\n[err \(err)]" : "")
                busy = false
            }
        }
    }
}
