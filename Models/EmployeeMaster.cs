namespace CentralAuthApi.Models
{
    public class EmployeeMaster
    {
        public int Id { get; set; }

        public int? SourceUserId { get; set; }       // ← add ?
        public string? Status { get; set; }

        public string? Username { get; set; }           // username (numeric code or text)

        public string? Credential { get; set; }         // hashed password from old system

        public string? FullName { get; set; }           // full_name

        public string? EmployeeCode { get; set; }       // employee_code e.g. AG00001001

        public string? DivisionHead { get; set; }       // division_head

     

        public string? IsRegular { get; set; }          // is_regular (1 or 0)

        public string? Designation { get; set; }        // designation

        public string? Gender { get; set; }             // gender

        public string? Doj { get; set; }                // date of joining

        public string? Email { get; set; }              // email

        public string? Mobile { get; set; }             // mobile

        public string? WhatsappNumber { get; set; }     // whatsapp_number

        public string? EmpCompanyId { get; set; }       // emp_company_id

        public string? EmpDivisionId { get; set; }      // emp_division_id

        public string? EmpSubdivisionId { get; set; }   // emp_subdivision_id

        public string? GroupId { get; set; }            // group_id

        public string? WorkLocation { get; set; }       // work_location

        public string? UserPhoto { get; set; }          // user_photo

        public string? Nationality { get; set; }        // nationality
    }
}