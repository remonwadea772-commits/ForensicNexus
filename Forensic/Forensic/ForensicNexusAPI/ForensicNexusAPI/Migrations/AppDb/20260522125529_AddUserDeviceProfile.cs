using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ForensicNexusAPI.Migrations.AppDb
{
    /// <inheritdoc />
    public partial class AddUserDeviceProfile : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "DeviceName",
                table: "Users",
                type: "nvarchar(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "OperatingSystem",
                table: "Users",
                type: "nvarchar(50)",
                maxLength: 50,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "DeviceName",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "OperatingSystem",
                table: "Users");
        }
    }
}
