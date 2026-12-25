import Foundation
import Virtualization

var fds = [Int32](repeating: -1, count: 2)
precondition(socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0)
let schedule = ProcessInfo.processInfo.environment["LAB_ORDER"] ?? ""
precondition(schedule.count <= 60 && schedule.allSatisfy { "01234567".contains($0) })
var machines = [VZVirtualMachine]()
for role in 0...1 {
    let config = VZVirtualMachineConfiguration()
    let loader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: "Image"))
    loader.initialRamdiskURL = URL(fileURLWithPath: "guest.gz")
    loader.commandLine = "console=hvc0 rdinit=/init quiet panic=0 lemma_fault_lab=1 role=\(role) order=\(schedule)"
    config.bootLoader = loader
    config.cpuCount = 1
    config.memorySize = 384 * 1024 * 1024
    config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
    serial.attachment = VZFileHandleSerialPortAttachment(
        fileHandleForReading: nil, fileHandleForWriting: .standardOutput)
    config.serialPorts = [serial]
    let net = VZVirtioNetworkDeviceConfiguration()
    net.attachment = VZFileHandleNetworkDeviceAttachment(
        fileHandle: FileHandle(fileDescriptor: fds[role], closeOnDealloc: false))
    config.networkDevices = [net]
    try config.validate()
    let machine = VZVirtualMachine(configuration: config)
    machine.start { result in
        if case .failure(let error) = result { print(error); exit(1) }
    }
    machines.append(machine)
}
dispatchMain()
