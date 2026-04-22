namespace CentralAuthApi.Models
{
    public class ApiResponse<T>
    {
        public bool Success { get; set; }
        public int StatusCode { get; set; }
        public string Message { get; set; } = string.Empty;
        public T? Data { get; set; }

        // ✅ Static factory methods — clean to use anywhere
        public static ApiResponse<T> Ok(T? data, string message = "Success.")
            => new() { Success = true, StatusCode = 200, Message = message, Data = data };

        public static ApiResponse<T> Created(T? data, string message = "Created successfully.")
            => new() { Success = true, StatusCode = 201, Message = message, Data = data };

        public static ApiResponse<T> Fail(int statusCode, string message)
            => new() { Success = false, StatusCode = statusCode, Message = message, Data = default };



        // ✅ Add this if missing
        public static ApiResponse<T> Fail(string message, T? data = default) =>
            new ApiResponse<T> { Success = false, Message = message, Data = data };
    }

    // ✅ Non-generic version for responses with no data (deletes, updates)
    public class ApiResponse : ApiResponse<object>
    {
        public static ApiResponse OkNoData(string message = "Success.")
            => new() { Success = true, StatusCode = 200, Message = message, Data = null };
    }
}