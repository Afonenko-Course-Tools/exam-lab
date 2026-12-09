using System;
public static class ExamLabLocalGroup
{
    public static bool Fail;
    public static string[] GetAdministratorSids()
    {
        if (Fail) throw new InvalidOperationException("simulated SAM failure");
        return new[] { "S-1-5-21-101-102-103-500", "S-1-5-21-201-202-203-1001" };
    }
}
