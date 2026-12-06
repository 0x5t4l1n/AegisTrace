import {CartesianGrid,Line,LineChart,ResponsiveContainer,Tooltip,XAxis,YAxis} from 'recharts'

export default function Chart({rows,title='CPU and memory utilization'}:{rows:{observed?:unknown,body?:unknown}[],title?:string}){
  const series=rows.map(row=>({...JSON.parse(String(row.body)),time:new Date(String(row.observed)).toLocaleTimeString()}))
  return <section><h2>{title}</h2>{series.length?<div className="chart">
    <ResponsiveContainer width="100%" height="100%"><LineChart data={series}><CartesianGrid stroke="var(--line)"/>
      <XAxis dataKey="time" minTickGap={36}/><YAxis domain={[0,100]} unit="%"/><Tooltip contentStyle={{background:'var(--surface)',color:'var(--text)'}}/>
      <Line type="linear" dataKey="cpu" name="CPU" stroke="var(--accent)" dot={series.length===1} isAnimationActive={false}/>
      <Line type="linear" dataKey="memory" name="Memory" stroke="var(--chart)" dot={series.length===1} isAnimationActive={false}/>
    </LineChart></ResponsiveContainer></div>:<p className="muted">Waiting for system metrics.</p>}</section>
}
