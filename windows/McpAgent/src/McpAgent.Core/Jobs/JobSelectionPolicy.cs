namespace McpAgent.Core.Jobs;

/// <summary>任务列表选中锁定（pin）与自动跟随（auto-follow）纯函数策略。</summary>
public static class JobSelectionPolicy
{
    public static (ManagedJob? Target, bool IsPinned) ResolveTarget(IReadOnlyList<ManagedJob> jobs, string? pinnedJobId)
    {
        if (jobs is null || jobs.Count == 0)
            return (null, false);

        if (!string.IsNullOrEmpty(pinnedJobId))
        {
            for (int i = 0; i < jobs.Count; i++)
            {
                if (string.Equals(jobs[i].JobId, pinnedJobId, StringComparison.Ordinal))
                    return (jobs[i], true);
            }
        }

        for (int i = 0; i < jobs.Count; i++)
        {
            var st = jobs[i].Status;
            if (string.Equals(st, "running", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(st, "queued", StringComparison.OrdinalIgnoreCase))
            {
                return (jobs[i], false);
            }
        }

        return (jobs[0], false);
    }
}
