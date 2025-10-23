import csv
import sqlite3
import json

CSV_FILE = 'process_events.csv'
DB_FILE = 'process_events.db'

# Schema for main events table
EVENTS_TABLE = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    site TEXT,
    device_name TEXT,
    process_id INTEGER,
    process_parent_spoofed BOOLEAN,
    socket_family INTEGER,
    socket_type TEXT,
    protocol INTEGER,
    source_port INTEGER,
    remote_address TEXT,
    remote_port INTEGER,
    last_event_id INTEGER,
    process_cmd_line_argument TEXT
);
"""

# Schema for ancestry table
ANCESTRY_TABLE = """
CREATE TABLE IF NOT EXISTS process_ancestry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER,
    ancestry_type TEXT CHECK(ancestry_type IN ('current', 'real')),
    process_full_path TEXT,
    process_pid INTEGER,
    process_binary_signed BOOLEAN,
    process_binary_mod_ts TEXT,
    FOREIGN KEY(event_id) REFERENCES events(id)
);
"""

def parse_ancestry(json_str):
    try:
        return json.loads(json_str) if json_str else []
    except json.JSONDecodeError:
        return []

def main():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    
    # Create tables
    c.execute(EVENTS_TABLE)
    c.execute(ANCESTRY_TABLE)

    with open(CSV_FILE, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        print("CSV Headers:", reader.fieldnames)  
        
        for row in reader:
            # Parse types
            print("Row values:", row)
            row['process_parent_spoofed'] = row['process_parent_spoofed'].strip().upper() == 'TRUE'
            for field in ['process_id', 'socket_family', 'protocol', 'source_port', 'remote_port', 'last_event_id']:
                row[field] = int(row[field]) if row[field] else None

            # Insert into events table
            c.execute("""
                INSERT INTO events (
                    timestamp, site, device_name, process_id, process_parent_spoofed,
                    socket_family, socket_type, protocol, source_port,
                    remote_address, remote_port, last_event_id, process_cmd_line_argument
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                row['timestamp'],
                row['site'],
                row['device_name'],
                row['process_id'],
                row['process_parent_spoofed'],
                row['socket_family'],
                row['socket_type'],
                row['protocol'],
                row['source_port'],
                row['remote_address'],
                row['remote_port'],
                row['last_event_id'],
                row.get('process_cmd_line_argument'),
            ))
            event_id = c.lastrowid

            # Parse and insert ancestry rows
            for ancestry_type in ['current', 'real']:
                ancestry_field = f"{ancestry_type}_process_ancestry"
                ancestry_list = parse_ancestry(row.get(ancestry_field))
                for item in ancestry_list:
                    c.execute("""
                        INSERT INTO process_ancestry (
                            event_id, ancestry_type, process_full_path, process_pid,
                            process_binary_signed, process_binary_mod_ts
                        ) VALUES (?, ?, ?, ?, ?, ?)
                    """, (
                        event_id,
                        ancestry_type,
                        item.get('processFullPath'),
                        item.get('processPid'),
                        str(item.get('processBinarySigned')).strip().lower() == 'true',
                        item.get('processBinaryModTs'),
                    ))

    conn.commit()
    conn.close()
    print("Data inserted successfully.")

if __name__ == "__main__":
    main()
