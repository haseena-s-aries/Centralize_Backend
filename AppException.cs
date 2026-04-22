namespace CentralAuthApi.Middleware
{
    public class AppException : Exception
    {
        public int StatusCode { get; }
        public AppException(string message, int statusCode = 500)
            : base(message) => StatusCode = statusCode;
    }

    public class NotFoundException : AppException { public NotFoundException(string m) : base(m, 404) { } }
    public class BadRequestException : AppException { public BadRequestException(string m) : base(m, 400) { } }
    public class UnauthorizedException : AppException { public UnauthorizedException(string m) : base(m, 401) { } }
    public class ForbiddenException : AppException { public ForbiddenException(string m) : base(m, 403) { } }
    public class DuplicateException : AppException { public DuplicateException(string m) : base(m, 409) { } }
}