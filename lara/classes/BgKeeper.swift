//
//  BgKeeper.swift
//  LARA-DBG: 后台保活（音频）—— 修复 RemoteCall 切后台即失效
//
//  原理：Info.plist 已声明 UIBackgroundModes=audio；用 AVAudioSession(.playback,
//  mixWithOthers) 循环播放 1 秒静音 WAV，iOS 会把进程当"正在后台播放音频"而不挂起。
//

import Foundation
import AVFoundation

final class BgKeeper {
    static let shared = BgKeeper()

    private var player: AVAudioPlayer?
    private(set) var active = false

    func start() {
        DispatchQueue.main.async { [weak self] in
            guard let self, !self.active else { return }
            do {
                let session = AVAudioSession.sharedInstance()
                try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
                try session.setActive(true)

                let p = try AVAudioPlayer(data: BgKeeper.silenceWav())
                p.numberOfLoops = -1
                p.volume = 0.0
                guard p.play() else {
                    NSLog("[BgKeeper] play() returned false")
                    return
                }
                self.player = p
                self.active = true
                NSLog("[BgKeeper] audio keepalive started")
            } catch {
                NSLog("[BgKeeper] start failed: %@", error.localizedDescription)
            }
        }
    }

    func stop() {
        DispatchQueue.main.async { [weak self] in
            guard let self, self.active else { return }
            self.player?.stop()
            self.player = nil
            self.active = false
            try? AVAudioSession.sharedInstance().setActive(false)
            NSLog("[BgKeeper] audio keepalive stopped")
        }
    }

    /// 生成 1 秒 8kHz 单声道 16bit 静音 WAV
    private static func silenceWav() -> Data {
        let sampleRate = 8000
        let samples = sampleRate            // 1 秒
        let dataSize = samples * 2
        var d = Data()

        func u32(_ v: UInt32) { var x = v.littleEndian; withUnsafeBytes(of: &x) { d.append(contentsOf: $0) } }
        func u16(_ v: UInt16) { var x = v.littleEndian; withUnsafeBytes(of: &x) { d.append(contentsOf: $0) } }

        d.append(contentsOf: Array("RIFF".utf8))
        u32(UInt32(36 + dataSize))
        d.append(contentsOf: Array("WAVE".utf8))
        d.append(contentsOf: Array("fmt ".utf8))
        u32(16)
        u16(1)                              // PCM
        u16(1)                              // mono
        u32(UInt32(sampleRate))
        u32(UInt32(sampleRate * 2))         // byte rate
        u16(2)                              // block align
        u16(16)                             // bits per sample
        d.append(contentsOf: Array("data".utf8))
        u32(UInt32(dataSize))
        d.append(Data(count: dataSize))     // 全 0 = 静音
        return d
    }
}
