using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CentralAuthApi.Migrations
{
    /// <inheritdoc />
    public partial class removerole : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_UserAppAccesses_Users_UserId",
                table: "UserAppAccesses");

            migrationBuilder.DropPrimaryKey(
                name: "PK_UserAppAccesses",
                table: "UserAppAccesses");

            migrationBuilder.DropColumn(
                name: "RequestedApps",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "RequestedRole",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "Role",
                table: "Users");

            migrationBuilder.RenameTable(
                name: "UserAppAccesses",
                newName: "UserAppAccess");

            migrationBuilder.RenameIndex(
                name: "IX_UserAppAccesses_UserId",
                table: "UserAppAccess",
                newName: "IX_UserAppAccess_UserId");

            migrationBuilder.AddColumn<bool>(
                name: "IsAdmin",
                table: "Users",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddPrimaryKey(
                name: "PK_UserAppAccess",
                table: "UserAppAccess",
                column: "Id");

            migrationBuilder.CreateTable(
                name: "AppAccessRequests",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    UserId = table.Column<int>(type: "int", nullable: false),
                    AppKey = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Reason = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    Status = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    RequestedAt = table.Column<DateTime>(type: "datetime2", nullable: false),
                    ReviewedAt = table.Column<DateTime>(type: "datetime2", nullable: true),
                    ReviewedBy = table.Column<string>(type: "nvarchar(max)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AppAccessRequests", x => x.Id);
                    table.ForeignKey(
                        name: "FK_AppAccessRequests_Users_UserId",
                        column: x => x.UserId,
                        principalTable: "Users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AppAccessRequests_UserId",
                table: "AppAccessRequests",
                column: "UserId");

            migrationBuilder.AddForeignKey(
                name: "FK_UserAppAccess_Users_UserId",
                table: "UserAppAccess",
                column: "UserId",
                principalTable: "Users",
                principalColumn: "Id",
                onDelete: ReferentialAction.Cascade);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_UserAppAccess_Users_UserId",
                table: "UserAppAccess");

            migrationBuilder.DropTable(
                name: "AppAccessRequests");

            migrationBuilder.DropPrimaryKey(
                name: "PK_UserAppAccess",
                table: "UserAppAccess");

            migrationBuilder.DropColumn(
                name: "IsAdmin",
                table: "Users");

            migrationBuilder.RenameTable(
                name: "UserAppAccess",
                newName: "UserAppAccesses");

            migrationBuilder.RenameIndex(
                name: "IX_UserAppAccess_UserId",
                table: "UserAppAccesses",
                newName: "IX_UserAppAccesses_UserId");

            migrationBuilder.AddColumn<string>(
                name: "RequestedApps",
                table: "Users",
                type: "nvarchar(max)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RequestedRole",
                table: "Users",
                type: "nvarchar(50)",
                maxLength: 50,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Role",
                table: "Users",
                type: "nvarchar(max)",
                nullable: true);

            migrationBuilder.AddPrimaryKey(
                name: "PK_UserAppAccesses",
                table: "UserAppAccesses",
                column: "Id");

            migrationBuilder.AddForeignKey(
                name: "FK_UserAppAccesses_Users_UserId",
                table: "UserAppAccesses",
                column: "UserId",
                principalTable: "Users",
                principalColumn: "Id",
                onDelete: ReferentialAction.Cascade);
        }
    }
}
