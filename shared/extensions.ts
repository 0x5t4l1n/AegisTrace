import type {Event} from './contracts.ts'

export const extensionVersion = 1 as const

export type CollectorV1<C extends Event['category']> = {
  readonly version: typeof extensionVersion
  readonly category: C
  collect(): Promise<ReadonlyArray<Extract<Event,{category:C}>['data']>>
}

export type DetectionV1 = {
  readonly version: typeof extensionVersion
  readonly id: string
  evaluate(event: Readonly<Event>): Readonly<{
    value:number
    defaultThreshold:number
    evidence:Readonly<Record<string,string|number|boolean|null>>
  }> | undefined
}

export type AggregateV1 = Readonly<{
  category: Event['category']
  observations: number
  endpoints: number
}>

export type ReportGeneratorV1 = {
  readonly version: typeof extensionVersion
  generate(rows:ReadonlyArray<AggregateV1>): {mediaType:string; body:string}
}

export type AlertIntegrationV1 = {
  readonly version: typeof extensionVersion
  deliver(alert:Readonly<{
    id:string; endpointId:string; category:string; severity:'low'|'medium'|'high';
    createdAt:string; explanation:string; remediation:string
  }>): Promise<void>
}

export type EndpointPlatformV1 = {
  readonly version: typeof extensionVersion
  readonly platform: string
  collectors(): ReadonlyArray<CollectorV1<Event['category']>>
}
