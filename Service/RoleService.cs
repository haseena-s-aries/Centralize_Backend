// CentralAuthApi/Services/RoleService.cs
using System.Collections.Generic;

public static class RoleService
{
    // Central list of allowed/requestable roles
    public static readonly List<string> AllowedRoles = new List<string>
    {
        "User",
        "Manager",
        "Admin",
        "Approver",
        "HR",
        "Traveladmin",
        "SeniorManager",
        "IT Team",
        "Analysis Team",
        "Analysis User",
        "Piping Team",
        "Piping User",
        "Employee",
        "MarketingPerson",
        "TechnicalPerson",
        "CommercialPerson",
        "DCC"



    };
}
