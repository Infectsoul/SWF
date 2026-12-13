param([string]$Ports)
$code = @"
using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class Cap {
    const CallingConvention C = CallingConvention.Cdecl;
    [StructLayout(LayoutKind.Sequential)] struct Bpf { public uint len; public IntPtr insns; }
    [DllImport("kernel32.dll")] static extern bool SetDllDirectory(string path);
    [DllImport("wpcap.dll", CallingConvention=C)] static extern int pcap_findalldevs(ref IntPtr devs, StringBuilder err);
    [DllImport("wpcap.dll", CallingConvention=C)] static extern IntPtr pcap_open_live(IntPtr name, int snap, int promisc, int ms, StringBuilder err);
    [DllImport("wpcap.dll", CallingConvention=C)] static extern int pcap_datalink(IntPtr p);
    [DllImport("wpcap.dll", CallingConvention=C)] static extern int pcap_compile(IntPtr p, ref Bpf f, string s, int opt, uint mask);
    [DllImport("wpcap.dll", CallingConvention=C)] static extern int pcap_setfilter(IntPtr p, ref Bpf f);
    [DllImport("wpcap.dll", CallingConvention=C)] static extern int pcap_next_ex(IntPtr p, out IntPtr hdr, out IntPtr data);
    static readonly object gate = new object();

    public static void Start(string filter) {
        SetDllDirectory(Environment.SystemDirectory + "\\Npcap");
        var err = new StringBuilder(256);
        IntPtr dev = IntPtr.Zero;
        if (pcap_findalldevs(ref dev, err) != 0) throw new Exception(err.ToString());
        int opened = 0;
        for (; dev != IntPtr.Zero; dev = Marshal.ReadIntPtr(dev)) {
            IntPtr h = pcap_open_live(Marshal.ReadIntPtr(dev, IntPtr.Size), 65535, 0, 200, err);
            if (h == IntPtr.Zero) continue;
            int link = pcap_datalink(h);
            var f = new Bpf();
            if ((link != 0 && link != 1) || pcap_compile(h, ref f, filter, 1, 0xffffffff) != 0 || pcap_setfilter(h, ref f) != 0) continue;
            var t = new Thread(() => Loop(h, link));
            t.IsBackground = true;
            t.Start();
            opened++;
        }
        if (opened == 0) throw new Exception("nenhuma interface aberta (tente como administrador)");
    }

    static void Loop(IntPtr h, int link) {
        IntPtr hdr, data;
        int r;
        while ((r = pcap_next_ex(h, out hdr, out data)) >= 0) {
            if (r == 0) continue;
            double time = (uint)Marshal.ReadInt32(hdr) + Marshal.ReadInt32(hdr, 4) / 1e6;
            var buf = new byte[Marshal.ReadInt32(hdr, 8)];
            Marshal.Copy(data, buf, 0, buf.Length);
            int off = link == 0 ? 4 : 14;
            if (link == 1 && buf.Length > 18 && buf[12] == 0x81 && buf[13] == 0) off = 18;
            if (buf.Length <= off) continue;
            lock (gate) Console.WriteLine("P " + time.ToString(System.Globalization.CultureInfo.InvariantCulture) + " " + Convert.ToBase64String(buf, off, buf.Length - off));
        }
    }
}
"@
try {
    Add-Type -TypeDefinition $code
    $list = ($Ports -split ',' | ForEach-Object { "port $_" }) -join ' or '
    $filter = "tcp and ($list)"
    [Cap]::Start("($filter) or (vlan and $filter)")
    [Console]::WriteLine("READY")
    while ($null -ne [Console]::In.ReadLine()) { }
} catch {
    [Console]::WriteLine("ERR " + $_.Exception.Message)
    exit 1
}
