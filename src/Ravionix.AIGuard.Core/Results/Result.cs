// Copied from RavionixGuard (SentinelGuard) src/SentinelGuard.Core/Results/Result.cs at commit 6c350acdf8058d500d31f9a3a8423b58f974c467.
namespace Ravionix.AIGuard.Core.Results;

/// <summary>
/// Outcome codes shared by the scanner and its hosts. The numeric values are stable and must not
/// be reordered.
/// </summary>
public enum ResultCode
{
    Success = 0,
    InvalidArgument = 1,
    NotFound = 2,
    Unauthorized = 3,
    Conflict = 4,
    Timeout = 5,
    Unavailable = 6,
    Internal = 7,
}

/// <summary>
/// A non-throwing operation outcome. Used for expected failures (validation, authorisation,
/// missing data); exceptions remain reserved for genuinely unexpected conditions.
/// </summary>
public readonly record struct Result
{
    private Result(ResultCode code, string? error)
    {
        Code = code;
        Error = error;
    }

    public ResultCode Code { get; }

    public string? Error { get; }

    public bool IsSuccess => Code == ResultCode.Success;

    public bool IsFailure => !IsSuccess;

    public static Result Ok() => new(ResultCode.Success, null);

    public static Result Fail(ResultCode code, string error)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(error);
        if (code == ResultCode.Success)
        {
            throw new ArgumentOutOfRangeException(nameof(code), "A failure result cannot carry ResultCode.Success.");
        }

        return new Result(code, error);
    }

    public static Result Invalid(string error) => Fail(ResultCode.InvalidArgument, error);

    public static Result Unauthorized(string error) => Fail(ResultCode.Unauthorized, error);

    public static Result NotFound(string error) => Fail(ResultCode.NotFound, error);
}

/// <summary>A <see cref="Result"/> carrying a value on success.</summary>
public readonly record struct Result<T>
{
    private Result(ResultCode code, T? value, string? error)
    {
        Code = code;
        Value = value;
        Error = error;
    }

    public ResultCode Code { get; }

    public T? Value { get; }

    public string? Error { get; }

    public bool IsSuccess => Code == ResultCode.Success;

    public bool IsFailure => !IsSuccess;

    public static Result<T> Ok(T value) => new(ResultCode.Success, value, null);

    public static Result<T> Fail(ResultCode code, string error)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(error);
        if (code == ResultCode.Success)
        {
            throw new ArgumentOutOfRangeException(nameof(code), "A failure result cannot carry ResultCode.Success.");
        }

        return new Result<T>(code, default, error);
    }

    public static Result<T> Invalid(string error) => Fail(ResultCode.InvalidArgument, error);

    public static Result<T> Unauthorized(string error) => Fail(ResultCode.Unauthorized, error);

    public static Result<T> NotFound(string error) => Fail(ResultCode.NotFound, error);

    /// <summary>Returns the value, or throws if the result is a failure. For call sites that have already checked.</summary>
    public T ValueOrThrow() => IsSuccess
        ? Value!
        : throw new InvalidOperationException($"Result was {Code}: {Error}");

    public Result ToResult() => IsSuccess ? Result.Ok() : Result.Fail(Code, Error!);
}
