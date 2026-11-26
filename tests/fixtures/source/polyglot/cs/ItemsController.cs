using System.Data.SqlClient;
using Dapper;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Web;

public class ItemsController : Controller
{
    private readonly SqlConnection conn;

    public IActionResult Find([FromQuery] string name, string sort)
    {
        var cmd = new SqlCommand("SELECT * FROM Items WHERE Name = '" + name + "'", conn);
        cmd.CommandText = $"SELECT * FROM Items ORDER BY {sort}";
        var safe = new SqlCommand { CommandText = "SELECT * FROM Items WHERE Id = @id" };
        var items = conn.Query<Item>("SELECT * FROM Items WHERE Name = @name", new { name });
        var page = int.Parse(Request.Query["page"]);
        var other = DateTime.Parse(sort);
        return Ok(items);
    }
}
