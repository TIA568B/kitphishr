# kitphishr — code graph

Two files (`main.go`, `funcs.go`), one package (`main`), ~670 lines of Go.

## 1. Pipeline (data flow)

```mermaid
flowchart LR
    subgraph Input
        STDIN[/stdin URLs/]
        subgraph Feeds["GetPhishURLsFromManyFeeds (parallel, chosen with -feeds)"]
            PT[phishtank: getPhishTankURLs<br/>JSON, PT_API_KEY]
            OP[openphish: getOpenPhishURLs<br/>feed.txt]
            NL[github: getNewLinksToday<br/>Phishing.Database txt]
            PS[phishstats: getPhishStatsInfo<br/>CSV col 2]
        end
    end

    GUI{GetUserInput<br/>stdin is a TTY?}
    STDIN -- no TTY --> GUI
    Feeds -- TTY --> GUI

    GT[GenerateTargets<br/>walk path up to root<br/>+ guess .zip per level<br/>dedupe via seen map]
    GUI -- "[]PhishUrls" --> GT
    GT -- "chan string" --> targets[(targets)]

    subgraph W["fetch workers ×c (default 50)"]
        AT1[AttemptTarget<br/>GET with UA,<br/>Connection: close]
    end
    targets --> W
    W -- Response --> responses[(responses)]

    subgraph R["response workers ×c/2"]
        CHK{200 OK?}
        ZIPURL{URL ends .zip &<br/>0 < len < 100MB &<br/>Content-Type ~ zip}
        ZFD[ZipFromDir<br/>title has 'Index of /'<br/>collect a[href*=.zip]]
        AT2[AttemptTarget<br/>download href]
    end
    responses --> CHK --> ZIPURL
    ZIPURL -- yes: print URL --> DL1{-d?}
    ZIPURL -- no --> ZFD
    ZFD -- each href: print URL --> DL2{-d?}
    DL2 -- yes --> AT2

    DL1 -- yes --> tosave[(tosave)]
    AT2 --> tosave

    subgraph S["save workers ×10"]
        SR[Response.SaveResponse<br/>sanitize URL → filename<br/>truncate ≤255<br/>skip if fileExists]
    end
    tosave --> S
    S --> FILES[/kits/&lt;file&gt;/]
    S --> IDX[/kits/index<br/>timestamp,url,filename/]
```

Shutdown order in `main`: `close(targets)` → `wg.Wait()` → `close(responses)` → `rg.Wait()` → `close(tosave)` → `sg.Wait()`.

## 2. Call graph

```mermaid
flowchart TD
    main --> flag.Parse
    main --> SelectFeeds
    main --> MakeClient
    main --> GetUserInput
    main --> GenerateTargets
    main --> AttemptTarget
    main --> ZipFromDir
    main --> SaveResponse["Response.SaveResponse"]

    GetUserInput --> GetPhishURLsFromManyFeeds
    GetUserInput --> isatty["termutil.Isatty"]
    GetPhishURLsFromManyFeeds --> getPhishTankURLs
    GetPhishURLsFromManyFeeds --> getOpenPhishURLs
    GetPhishURLsFromManyFeeds --> getNewLinksToday
    GetPhishURLsFromManyFeeds --> getPhishStatsInfo
    getOpenPhishURLs --> getLineFeed
    getNewLinksToday --> getLineFeed
    getLineFeed --> fetchFeed
    getPhishTankURLs --> fetchFeed
    getPhishStatsInfo --> fetchFeed

    AttemptTarget --> NewResponse
    ZipFromDir --> goquery["goquery.NewDocumentFromReader"]
    SaveResponse --> fileExists

    classDef file_main fill:#dbeafe,stroke:#1e40af;
    classDef file_funcs fill:#dcfce7,stroke:#166534;
    classDef ext fill:#f3f4f6,stroke:#6b7280,stroke-dasharray:3 3;
    class main file_main;
    class SelectFeeds,getLineFeed,fetchFeed,MakeClient,GetUserInput,GenerateTargets,AttemptTarget,ZipFromDir,SaveResponse,GetPhishURLsFromManyFeeds,getPhishTankURLs,getOpenPhishURLs,getNewLinksToday,getPhishStatsInfo,NewResponse,fileExists file_funcs;
    class flag.Parse,isatty,goquery ext;
```

Blue = `main.go`, green = `funcs.go`, dashed = external library.

## 3. Types & globals

```mermaid
classDiagram
    class PhishUrls {
        +string URL
    }
    class Response {
        +int64 StatusCode
        +[]byte Body
        +string URL
        +int64 ContentLength
        +string ContentType
        +SaveResponse() (string, error)
    }
    class fetchFn {
        <<func type>>
        func() ([]PhishUrls, error)
    }
    fetchFn ..> PhishUrls : returns
    Response ..> PhishUrls : derived from URLs
```

| Global (main.go) | Flag | Default | Used by |
|---|---|---|---|
| `concurrency` | `-c` | 50 | fetch workers (×c), response workers (×c/2) |
| `to` | `-t` | 45s | `MakeClient` dial + client timeout |
| `verbose` | `-v` | false | logging throughout `main` |
| `downloadKits` | `-d` | false | creates output dir, enables `tosave` path |
| `ua` | `-u` | Chrome 80 UA | `AttemptTarget` (feeds use `kitphishr/1.0`) |
| `feedList` | `-feeds` | `all` | `SelectFeeds` (feeds used when stdin is a TTY) |
| `defaultOutputDir` | `-o` | `kits` | `main` (mkdir, index), `SaveResponse` |
| `index` | — | `kits/index` | save workers append CSV lines |

## 4. External dependencies

- `github.com/PuerkitoBio/goquery` — HTML parsing in `ZipFromDir`
- `github.com/andrew-d/go-termutil` — TTY detection in `GetUserInput`
- `github.com/gookit/color` — coloured verbose output in `main`

## Notes

- `MakeClient` sets `InsecureSkipVerify: true` (intentional for scanning phishing hosts).
- Feeds go through `fetchFeed`: 120s timeout, `kitphishr/1.0` UA, non-200 is an error. A failed feed is skipped (reported with `-v`); `GetPhishURLsFromManyFeeds` errors only if no feed gives any URLs.
- `ContentLength` is `-1` for chunked responses, so direct `.zip` hits without a length header are not treated as zips (they fall through to `ZipFromDir`).
