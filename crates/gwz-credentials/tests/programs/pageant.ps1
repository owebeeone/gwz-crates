# A window like Pageant's, for tests. It hands each question to the agent at the
# named pipe PIPE, and holds who asked until that has answered, as Pageant does.
param([string]$Pipe)
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.IO.Pipes;
using System.Runtime.InteropServices;

public static class Stand {
    delegate IntPtr Answer(IntPtr window, uint message, IntPtr w, IntPtr l);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Class {
        public uint style; public Answer answer; public int a, b;
        public IntPtr instance, icon, cursor, brush; public string menu, name;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Data { public IntPtr kind; public int length; public IntPtr text; }
    [DllImport("user32", CharSet = CharSet.Unicode)] static extern ushort RegisterClassW(ref Class c);
    [DllImport("user32", CharSet = CharSet.Unicode)] static extern IntPtr CreateWindowExW(uint e, string c,
        string n, uint s, int x, int y, int w, int h, IntPtr p, IntPtr m, IntPtr i, IntPtr l);
    [DllImport("user32")] static extern IntPtr DefWindowProcW(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32")] static extern int GetMessageW(byte[] m, IntPtr h, uint a, uint b);
    [DllImport("user32")] static extern IntPtr DispatchMessageW(byte[] m);

    static byte[] Read(Stream from) {
        byte[] head = Exactly(from, 4);
        int length = head[0] << 24 | head[1] << 16 | head[2] << 8 | head[3];
        byte[] all = new byte[4 + length];
        head.CopyTo(all, 0);
        Exactly(from, length).CopyTo(all, 4);
        return all;
    }

    static byte[] Exactly(Stream from, int count) {
        byte[] bytes = new byte[count];
        for (int done = 0; done < count;) {
            int more = from.Read(bytes, done, count - done);
            if (more == 0) { throw new EndOfStreamException(); }
            done += more;
        }
        return bytes;
    }

    public static void Run(string pipe) {
        Answer answer = (window, message, w, l) => {
            if (message != 0x4a) { return DefWindowProcW(window, message, w, l); }
            try {
                Data data = (Data)Marshal.PtrToStructure(l, typeof(Data));
                if (data.kind.ToInt64() != 0x804e50ba) { return IntPtr.Zero; }
                string name = Marshal.PtrToStringAnsi(data.text);
                using (var map = MemoryMappedFile.OpenExisting(name))
                using (var shared = map.CreateViewStream())
                using (var agent = new NamedPipeClientStream(".", pipe, PipeDirection.InOut)) {
                    agent.Connect(5000);
                    byte[] question = Read(shared);
                    agent.Write(question, 0, question.Length);
                    byte[] reply = Read(agent);
                    shared.Position = 0;
                    shared.Write(reply, 0, reply.Length);
                }
                return (IntPtr)1;
            } catch (Exception error) {
                Console.Error.WriteLine(error);
                return IntPtr.Zero;
            }
        };
        Class c = new Class();
        c.answer = answer;
        c.name = "Pageant";
        RegisterClassW(ref c);
        IntPtr made = CreateWindowExW(0, "Pageant", "Pageant", 0, 0, 0, 0, 0, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (made == IntPtr.Zero) { throw new Exception("no window"); }
        byte[] next = new byte[64];
        while (GetMessageW(next, IntPtr.Zero, 0, 0) > 0) { DispatchMessageW(next); }
        GC.KeepAlive(answer);
    }
}
'@
[Stand]::Run($Pipe)
