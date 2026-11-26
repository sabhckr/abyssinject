"""Read-only views over stored results, shared by the CLI and the API.

Each function takes a database session and returns plain data (dicts or
contract documents). Nothing here renders output, writes to the database or
touches the network.
"""
