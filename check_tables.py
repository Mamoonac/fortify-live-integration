
from backend.database.connection import get_connection


def check_columns():
    connection = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        tables = [
            "users",
            "targets",
            "scans",
            "findings",
            "recommendations",
            "reports",
        ]

        for table in tables:
            print(f"\n--- {table.upper()} ---")

            cursor.execute("""
                SELECT column_name, data_type
                FROM information_schema.columns
                WHERE table_schema = 'public'
                AND table_name = %s
                ORDER BY ordinal_position;
            """, (table,))

            for column, data_type in cursor.fetchall():
                print(f"{column}: {data_type}")

        cursor.close()

    except Exception as error:
        print("Database error:", error)

    finally:
        if connection:
            connection.close()


if __name__ == "__main__":
    check_columns()
