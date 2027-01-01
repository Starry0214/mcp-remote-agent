using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace McpAgent.Core.Jobs;

public sealed record LeaseAcquireResult(
    bool Acquired,
    string LockKey,
    string? LeaseToken,
    string? HolderJobId,
    string? HolderSessionId,
    int? RetryAfterSeconds,
    string? ErrorCode = null,
    string? Message = null);

public sealed class ResourceLeaseManager
{
    private static readonly Regex LockKeyPattern = new(@"^[A-Za-z0-9:._-]{1,128}\z", RegexOptions.Compiled);

    private sealed class LeaseEntry
    {
        public required string LockKey { get; init; }
        public required string LeaseToken { get; init; }
        public required string HolderJobId { get; set; }
        public required string HolderSessionId { get; init; }
        public required long AcquiredAtMs { get; init; }
        public long? ExpiresAtMs { get; init; } // null for unlimited-timeout jobs
    }

    private sealed class Waiter
    {
        public required string LockKey { get; init; }
        public required string JobIdPlaceholder { get; init; }
        public required string SessionId { get; init; }
        public long? TtlMs { get; init; }
        public TaskCompletionSource<bool> Ready { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool Canceled { get; set; }
        public LeaseEntry? GrantedEntry { get; set; }
    }

    private sealed class KeySlot
    {
        public object Sync { get; } = new();
        public LeaseEntry? Current { get; set; }
        public Queue<Waiter> Waiters { get; } = new();
        public bool Removed { get; set; }
    }

    private readonly object _slotsLock = new();
    private readonly Dictionary<string, KeySlot> _slots = new(StringComparer.OrdinalIgnoreCase);

    public static bool IsValidLockKey(string? lockKey)
        => !string.IsNullOrEmpty(lockKey) && LockKeyPattern.IsMatch(lockKey);

    public static TimeSpan? ComputeTtl(int effectiveTimeoutSeconds)
    {
        // Unlimited-timeout background jobs bind lease lifetime to the job/process,
        // avoiding a fixed 300s expiry split-brain.
        if (effectiveTimeoutSeconds <= 0) return null;
        return TimeSpan.FromSeconds(effectiveTimeoutSeconds + 60);
    }

    private KeySlot GetOrCreateSlot(string key)
    {
        lock (_slotsLock)
        {
            if (!_slots.TryGetValue(key, out var slot) || slot.Removed)
            {
                slot = new KeySlot();
                _slots[key] = slot;
            }
            return slot;
        }
    }

    private bool TryGetSlot(string key, out KeySlot slot)
    {
        lock (_slotsLock)
        {
            return _slots.TryGetValue(key, out slot!) && !slot.Removed;
        }
    }

    private void TryCleanupIdleSlot(string key, KeySlot slot)
    {
        // Fixed lock order: _slotsLock -> slot.Sync (never reverse)
        lock (_slotsLock)
        {
            lock (slot.Sync)
            {
                DrainCanceledWaitersLocked(slot);
                if (!slot.Removed && slot.Current == null && slot.Waiters.Count == 0)
                {
                    if (_slots.TryGetValue(key, out var existing) && ReferenceEquals(existing, slot))
                    {
                        _slots.Remove(key);
                        slot.Removed = true;
                    }
                }
            }
        }
    }

    private static void DrainCanceledWaitersLocked(KeySlot slot)
    {
        while (slot.Waiters.Count > 0 && slot.Waiters.Peek().Canceled)
        {
            slot.Waiters.Dequeue();
        }
    }

    private static void ExpireCurrentIfNeededLocked(KeySlot slot, long nowMs)
    {
        if (slot.Current != null && slot.Current.ExpiresAtMs.HasValue && slot.Current.ExpiresAtMs.Value <= nowMs)
        {
            slot.Current = null;
        }
    }

    private static bool HandOffToNextWaiterLocked(KeySlot slot, long nowMs)
    {
        while (slot.Waiters.Count > 0)
        {
            var next = slot.Waiters.Dequeue();
            if (next.Canceled) continue;

            var token = Guid.NewGuid().ToString("N");
            var entry = new LeaseEntry
            {
                LockKey = next.LockKey,
                LeaseToken = token,
                HolderJobId = next.JobIdPlaceholder,
                HolderSessionId = next.SessionId,
                AcquiredAtMs = nowMs,
                ExpiresAtMs = next.TtlMs.HasValue ? nowMs + next.TtlMs.Value : null,
            };
            slot.Current = entry;
            next.GrantedEntry = entry;
            next.Ready.TrySetResult(true);
            return true;
        }
        return false;
    }

    public async Task<LeaseAcquireResult> AcquireAsync(
        string lockKey,
        string sessionId,
        string jobIdPlaceholder,
        TimeSpan? ttl,
        TimeSpan maxWait,
        CancellationToken ct = default)
    {
        if (!IsValidLockKey(lockKey))
        {
            return new LeaseAcquireResult(
                false, lockKey ?? "", null, null, null, null,
                "INVALID_LOCK_KEY", "lock_key 格式非法，仅允许 1-128 位字母、数字及 :._-");
        }

        var normalizedKey = lockKey;
        var normalizedSession = sessionId ?? "";
        long? ttlMs = ttl.HasValue ? Math.Max(1L, (long)Math.Ceiling(ttl.Value.TotalMilliseconds)) : null;
        var waitMs = maxWait <= TimeSpan.Zero ? 0L : (long)Math.Ceiling(maxWait.TotalMilliseconds);
        var deadlineMs = Environment.TickCount64 + waitMs;

        while (true)
        {
            var slot = GetOrCreateSlot(normalizedKey);
            Waiter? waiter = null;
            LeaseAcquireResult? immediate = null;
            var retryRemoved = false;

            lock (slot.Sync)
            {
                if (slot.Removed)
                {
                    retryRemoved = true;
                }
                else
                {
                    var nowMs = Environment.TickCount64;
                    ExpireCurrentIfNeededLocked(slot, nowMs);
                    DrainCanceledWaitersLocked(slot);

                    // If current expired while live waiters are queued, hand off to head waiter first
                    if (slot.Current == null && slot.Waiters.Count > 0)
                    {
                        HandOffToNextWaiterLocked(slot, nowMs);
                        DrainCanceledWaitersLocked(slot);
                    }

                    if (slot.Current == null && slot.Waiters.Count == 0 && !ct.IsCancellationRequested)
                    {
                        var token = Guid.NewGuid().ToString("N");
                        slot.Current = new LeaseEntry
                        {
                            LockKey = normalizedKey,
                            LeaseToken = token,
                            HolderJobId = jobIdPlaceholder,
                            HolderSessionId = normalizedSession,
                            AcquiredAtMs = nowMs,
                            ExpiresAtMs = ttlMs.HasValue ? nowMs + ttlMs.Value : null,
                        };
                        return new LeaseAcquireResult(true, normalizedKey, token, jobIdPlaceholder, normalizedSession, null);
                    }

                    var remainingMs = deadlineMs - nowMs;
                    if (remainingMs <= 0 || ct.IsCancellationRequested)
                    {
                        var cur = slot.Current;
                        var retryAfter = cur?.ExpiresAtMs.HasValue == true
                            ? Math.Max(1, (int)Math.Ceiling((cur.ExpiresAtMs.Value - nowMs) / 1000.0))
                            : 5;
                        immediate = new LeaseAcquireResult(
                            false,
                            normalizedKey,
                            null,
                            cur?.HolderJobId,
                            string.IsNullOrEmpty(cur?.HolderSessionId) ? null : cur!.HolderSessionId,
                            retryAfter,
                            "LOCK_BUSY",
                            $"资源锁 {normalizedKey} 正被任务 {cur?.HolderJobId ?? "unknown"} 占用");
                    }
                    else
                    {
                        waiter = new Waiter
                        {
                            LockKey = normalizedKey,
                            JobIdPlaceholder = jobIdPlaceholder,
                            SessionId = normalizedSession,
                            TtlMs = ttlMs,
                        };
                        slot.Waiters.Enqueue(waiter);
                    }
                }
            }

            if (retryRemoved) continue;
            if (immediate != null) return immediate;

            var delayMs = Math.Max(0L, deadlineMs - Environment.TickCount64);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var completed = await Task.WhenAny(waiter!.Ready.Task, Task.Delay((int)Math.Min(int.MaxValue, delayMs), cts.Token)).ConfigureAwait(false);
            cts.Cancel();

            var shouldCleanup = false;
            lock (slot.Sync)
            {
                var nowMs = Environment.TickCount64;
                if (waiter.GrantedEntry != null)
                {
                    if (!ct.IsCancellationRequested && completed == waiter.Ready.Task)
                    {
                        return new LeaseAcquireResult(
                            true,
                            normalizedKey,
                            waiter.GrantedEntry.LeaseToken,
                            waiter.GrantedEntry.HolderJobId,
                            string.IsNullOrEmpty(waiter.GrantedEntry.HolderSessionId) ? null : waiter.GrantedEntry.HolderSessionId,
                            null);
                    }

                    // Timed out or canceled right after atomic handoff: release and relay to next waiter
                    waiter.Canceled = true;
                    if (slot.Current != null && slot.Current.LeaseToken == waiter.GrantedEntry.LeaseToken)
                    {
                        slot.Current = null;
                        if (!HandOffToNextWaiterLocked(slot, nowMs))
                        {
                            shouldCleanup = true;
                        }
                    }
                }
                else
                {
                    waiter.Canceled = true;
                    ExpireCurrentIfNeededLocked(slot, nowMs);
                    DrainCanceledWaitersLocked(slot);
                    if (slot.Current == null)
                    {
                        if (!HandOffToNextWaiterLocked(slot, nowMs) && slot.Waiters.Count == 0)
                        {
                            shouldCleanup = true;
                        }
                    }
                }
            }

            if (shouldCleanup)
            {
                TryCleanupIdleSlot(normalizedKey, slot);
            }
        }
    }

    public void BindJobId(string lockKey, string leaseToken, string actualJobId)
    {
        if (!TryGetSlot(lockKey, out var slot)) return;
        lock (slot.Sync)
        {
            if (slot.Current != null && slot.Current.LeaseToken == leaseToken)
            {
                slot.Current.HolderJobId = actualJobId;
            }
        }
    }

    /// <summary>
    /// Atomic Compare-And-Delete release: only removes the lease if leaseToken matches the current holder.
    /// Atomically hands off ownership to the next non-canceled FIFO waiter to prevent lost wakeups.
    /// </summary>
    public bool Release(string lockKey, string leaseToken)
    {
        if (string.IsNullOrEmpty(lockKey) || string.IsNullOrEmpty(leaseToken)) return false;
        if (!TryGetSlot(lockKey, out var slot)) return false;

        var shouldCleanup = false;
        lock (slot.Sync)
        {
            if (slot.Current == null || slot.Current.LeaseToken != leaseToken)
                return false;

            slot.Current = null;
            var nowMs = Environment.TickCount64;
            if (!HandOffToNextWaiterLocked(slot, nowMs))
            {
                DrainCanceledWaitersLocked(slot);
                shouldCleanup = slot.Waiters.Count == 0;
            }
        }

        if (shouldCleanup)
        {
            TryCleanupIdleSlot(lockKey, slot);
        }
        return true;
    }
}
