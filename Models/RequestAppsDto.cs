namespace CentralAuthApi.Models
{
    public class RequestAppsDto
    {

        public string Email { get; set; } = "";
        public List<string> RequestedApps { get; set; } = [];
    }
}
