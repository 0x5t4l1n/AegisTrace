import {CartesianGrid,Line,LineChart,ResponsiveContainer,Tooltip,XAxis,YAxis} from 'recharts'

export default function Chart({rows,title='CPU and memory utilization',mode='system'}:{rows:{observed?:unknown,body?:unknown}[],title?:string,mode?:'system'|'keyboard'}){
  const series=rows.map(row=>({...JSON.parse(String(row.body)),time:new Date(String(row.observed)).toLocaleTimeString()}))
  const isKeyboard=mode==='keyboard'
  return <section><h2>{title}</h2>{series.length?<div className="chart">
    <ResponsiveContainer width="100%" height="100%"><LineChart data={series}><CartesianGrid stroke="var(--line)"/>
      <XAxis dataKey="time" minTickGap={36}/><YAxis domain={isKeyboard?[0,'auto']:[0,100]} unit={isKeyboard?'':'%'}/><Tooltip contentStyle={{background:'var(--surface)',color:'var(--text)'}}/>
      <Line type="linear" dataKey={isKeyboard?'keystrokes':'cpu'} name={isKeyboard?'Keystrokes':'CPU'} stroke="var(--accent)" dot={series.length===1} isAnimationActive={false}/>
      <Line type="linear" dataKey={isKeyboard?'typingFrequency':'memory'} name={isKeyboard?'Keys/min':'Memory'} stroke="var(--chart)" dot={series.length===1} isAnimationActive={false}/>
    </LineChart></ResponsiveContainer></div>:<p className="muted">{isKeyboard?'No aggregate keyboard activity recorded.':'Waiting for system metrics.'}</p>}</section>
}
