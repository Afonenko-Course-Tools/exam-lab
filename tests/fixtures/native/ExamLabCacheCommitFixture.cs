using System.IO;
public static class ExamLabCacheCommitFixture
{
    public static int Calls, FailuresRemaining, ErrorCode;
    public static void BeforeCommit()
    {
        Calls++;
        if (FailuresRemaining > 0) {
            FailuresRemaining--;
            throw new IOException("Simulated cache commit failure", ErrorCode);
        }
    }
}
