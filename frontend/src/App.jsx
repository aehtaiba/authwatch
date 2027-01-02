import { useState, useEffect } from 'react'

import './App.css'

function App() {
const [report, setReport] = useState(null)

useEffect(() =>{
  fetch("http://127.0.0.1:8000/api/report")
    .then((res) => res.json())
    .then((data) => setReport(data))
}, [])

  return (
    <>
        
          <h1>Authwatch</h1>
          {report && <p>Total events: {report.summary.total_events}</p>}
          
    </>
  )
}

export default App
