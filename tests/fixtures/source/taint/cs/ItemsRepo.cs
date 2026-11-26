using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Data;

public class ItemsRepo : Controller
{
    private readonly SqlConnection conn;

    public IActionResult Search([FromQuery] string name, [FromQuery] string id)
    {
        Lookup(name);
        ById(int.Parse(id));
        var cmd = new SqlCommand("SELECT * FROM Items WHERE Name = @name", conn);
        cmd.Parameters.AddWithValue("@name", name);
        return Ok();
    }

    private void Lookup(string name)
    {
        var cmd = new SqlCommand($"SELECT * FROM Items WHERE Name = '{name}'", conn);
        cmd.ExecuteReader();
    }

    private void ById(int id)
    {
        var cmd = new SqlCommand("SELECT * FROM Items WHERE Id = " + id, conn);
        cmd.ExecuteReader();
    }
}
