using System;
using System.Runtime.InteropServices;

namespace ExamLab {
    [ComImport, Guid("A5CD92FF-29BE-454C-8D04-D82879FB3F1B")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IVirtualDesktopManager {
        void IsWindowOnCurrentVirtualDesktop(IntPtr window, [MarshalAs(UnmanagedType.Bool)] out bool current);
    }

    public sealed class DesktopVisibility {
        private readonly IVirtualDesktopManager manager =
            (IVirtualDesktopManager)Activator.CreateInstance(Type.GetTypeFromCLSID(
                new Guid("AA509086-5CA9-4C25-8F95-589D3C07B48A")));

        public bool IsCurrent(IntPtr window) {
            bool current;
            manager.IsWindowOnCurrentVirtualDesktop(window, out current);
            return current;
        }
    }
}
