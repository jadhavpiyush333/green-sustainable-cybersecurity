"""Start the G-SEC web dashboard."""

import uvicorn

if __name__ == "__main__":
    print("Starting G-SEC Command Center at http://127.0.0.1:8000 ...")
    uvicorn.run("gsec.api:app", host="127.0.0.1", port=8000, reload=False)
