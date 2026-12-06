function Mark() {
  return (
    <svg className="zs-mark" viewBox="0 0 64 64" aria-hidden="true">
      <rect x="2" y="2" width="60" height="60" rx="16" fill="none" stroke="currentColor" strokeWidth="2" />
      <path d="M32 50 V18" stroke="currentColor" strokeWidth="2" fill="none" />
      <path d="M32 42 C22 37 16 30 14 20 C24 23 29 31 32 42Z" fill="currentColor" />
      <path d="M32 34 C42 29 49 22 52 14 C41 17 35 25 32 34Z" fill="currentColor" />
    </svg>
  )
}

export default function Page() {
  return (
    <div className="zs-root">
      <header className="zs-top">
        <div className="zs-top-brand">
          <Mark />
          <div>
            <p className="zs-top-kicker">江苏中舜</p>
            <p className="zs-top-name">园林景观有限公司</p>
          </div>
        </div>
      </header>
      <main className="zs-home">
        <p className="zs-kicker">公司页面</p>
        <h1>江苏中舜园林景观有限公司</h1>
        <p className="zs-lead">园林景观、市政与绿化养护。本页只展示公司信息，打开即可查看。</p>
        <section className="zs-grid">
          <article className="zs-card">
            <h2>公司</h2>
            <dl>
              <div>
                <dt>名称</dt>
                <dd>江苏中舜园林景观有限公司</dd>
              </div>
              <div>
                <dt>信用代码</dt>
                <dd>9132011433930744XD</dd>
              </div>
              <div>
                <dt>法定代表人</dt>
                <dd>丁茜</dd>
              </div>
              <div>
                <dt>成立日期</dt>
                <dd>2015-05-11</dd>
              </div>
              <div>
                <dt>注册资本</dt>
                <dd>1000 万元人民币</dd>
              </div>
              <div>
                <dt>地址</dt>
                <dd>南京市雨花台区雨花街道 77 号-58 屋</dd>
              </div>
            </dl>
          </article>
          <article className="zs-card">
            <h2>经营范围</h2>
            <p>
              园林景观工程、室内外装饰工程、市政工程、灌溉工程、土石方工程、消防工程、幕墙工程的设计与施工；花卉、苗木、建材、电线电缆销售；门窗与电气设备销售、安装；劳务、物业管理与绿化养护。
            </p>
          </article>
        </section>
      </main>
    </div>
  )
}
