using System.Data;
using Microsoft.EntityFrameworkCore;

namespace NetGuard.Server.Data;

/// <summary>
/// Upgrade aditiv al schemei (SQLite și PostgreSQL): creează tabelele și indexurile lipsă și adaugă
/// coloanele noi, comparând modelul EF cu baza existentă, fără a pierde date. Acoperă schimbările
/// aditive (singurele făcute până acum); redenumirile/ștergerile de coloane ar cere migrări EF.
/// </summary>
public static class SchemaUpgrader
{
    public static void Upgrade(NetGuardDb db, ILogger log)
    {
        if (db.Database.EnsureCreated()) return; // bază nouă: schema completă creată direct

        var pg = db.Database.IsNpgsql();
        var conn = db.Database.GetDbConnection();
        if (conn.State != ConnectionState.Open) conn.Open();

        var existingTables = Query(conn, pg
                ? "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()"
                : "SELECT name FROM sqlite_master WHERE type='table'")
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // 1. Tabele/indexuri lipsă: rulăm doar instrucțiunile din scriptul generat care lipsesc
        var script = db.Database.GenerateCreateScript();
        var indexes = new List<string>();
        foreach (var stmt in script.Split(";", StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).Where(s => s.Length > 0))
        {
            if (stmt.StartsWith("CREATE TABLE", StringComparison.OrdinalIgnoreCase))
            {
                var name = stmt.Split('"')[1];
                if (existingTables.Contains(name)) continue;
                Exec(conn, stmt);
                log.LogInformation("Schemă: tabel nou creat {Table}", name);
            }
            else if (stmt.StartsWith("CREATE", StringComparison.OrdinalIgnoreCase) && stmt.Contains(" INDEX ", StringComparison.OrdinalIgnoreCase))
            {
                // Indexurile pot folosi coloane care încă nu există: le creăm după pasul 2
                indexes.Add(stmt.Replace("CREATE UNIQUE INDEX", "CREATE UNIQUE INDEX IF NOT EXISTS").Replace("CREATE INDEX", "CREATE INDEX IF NOT EXISTS"));
            }
        }

        // 2. Coloane lipsă în tabelele existente
        foreach (var entity in db.Model.GetEntityTypes())
        {
            var table = entity.GetTableName();
            if (table is null || !existingTables.Contains(table)) continue;
            var columns = Query(conn, pg
                    ? $"SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = '{table.Replace("'", "''")}'"
                    : $"SELECT name FROM pragma_table_info('{table.Replace("'", "''")}')")
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var storeObject = Microsoft.EntityFrameworkCore.Metadata.StoreObjectIdentifier.Table(table, null);

            foreach (var prop in entity.GetProperties())
            {
                var column = prop.GetColumnName(storeObject);
                if (column is null || columns.Contains(column)) continue;
                var type = prop.GetColumnType();
                var def = prop.IsNullable ? "" : " NOT NULL DEFAULT " + DefaultFor(prop.ClrType, type, pg);
                Exec(conn, $"ALTER TABLE \"{table}\" ADD COLUMN \"{column}\" {type}{def}");
                log.LogInformation("Schemă: coloană nouă {Table}.{Column}", table, column);
            }
        }

        // 3. Indexurile lipsă (după ce toate coloanele există)
        foreach (var stmt in indexes) Exec(conn, stmt);
    }

    private static string DefaultFor(Type t, string storeType, bool pg)
    {
        t = Nullable.GetUnderlyingType(t) ?? t;
        if (t == typeof(string)) return "''";
        if (t.IsEnum) return $"'{Enum.GetNames(t)[0]}'";
        if (t == typeof(DateTime)) return pg ? "'0001-01-01 00:00:00+00'" : "'0001-01-01 00:00:00'";
        if (t == typeof(Guid)) return "'00000000-0000-0000-0000-000000000000'";
        if (t == typeof(bool)) return pg ? "false" : "0";
        return storeType.Equals("REAL", StringComparison.OrdinalIgnoreCase) ? "0.0" : "0";
    }

    private static List<string> Query(System.Data.Common.DbConnection conn, string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        using var r = cmd.ExecuteReader();
        var list = new List<string>();
        while (r.Read()) list.Add(r.GetString(0));
        return list;
    }

    private static void Exec(System.Data.Common.DbConnection conn, string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}
