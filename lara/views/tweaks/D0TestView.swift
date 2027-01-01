//
//  D0TestView.swift
//  LARA-DBG D0 验证页面
//

import SwiftUI

struct D0TestView: View {
    @State private var pidText: String = String(getpid())
    @State private var log: String = "输入目标 PID（默认本进程），点「运行」开始。"
    @State private var running = false

    var body: some View {
        Form {
            Section(header: Text("D0 验证：vmmapremotepage 写回 + 线程枚举")) {
                TextField("目标 PID（默认本进程）", text: $pidText)
                    .keyboardType(.numberPad)
                Button("运行 D0 测试") { run() }
                    .disabled(running)
                Text("建议先填自己(\(getpid()))，再填另一个 App 的 PID 复测远程写。")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
            Section(header: Text("结果（同时保存到 /var/mobile/Media/lara-dbg/d0_result.txt）")) {
                ScrollView {
                    Text(log)
                        .font(.system(.footnote, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .navigationTitle("D0 验证")
    }

    private func run() {
        running = true
        let p: pid_t = pid_t(pidText) ?? getpid()
        DispatchQueue.global().async {
            d0_run_all(p)
            let s = String(cString: d0_result_log())
            DispatchQueue.main.async {
                self.log = s
                self.running = false
            }
        }
    }
}
