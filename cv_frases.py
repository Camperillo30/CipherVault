"""
cv_frases.py – Frases de contraseña en español (fáciles de recordar, difíciles de adivinar).

Lista propia de 1375 palabras comunes, sin tildes ni eñes (se escriben igual en
cualquier teclado). Cada palabra al azar aporta log2(1375) ≈ 10,4 bits: 5 palabras ≈ 52
bits, 6 ≈ 62 bits; un número y una mayúscula suman unos 4 más. Se eligen con `secrets` (azar
criptográfico). Sin dependencias.

© 2026 S.C.A - CipherVault. Todos los derechos reservados.
"""
from __future__ import annotations

import math
import secrets

_WORDS_TEXT = """
abanico abecedario abeja abierto abismo abogado abono abrazo abrigo abrir abuelo acampar acantilado
aceite aceptar acercar acero acordar acordeon activo actuar acuarela acuario adivinanza admirar
adornar adorno aduana afiche afluente agenda agil agitar agosto agradar agua aguacate agudo aguila
aguja agujero ahorrar ahorro aire ajedrez ajo ajonjoli ala alacena alambique alambre alameda alba
albahaca alberca alcachofa alcalde alcancia alcanzar aldea alegrar alegre alegria aleta alfarero
alfiler alfombra algarrobo algodon alhaja aliento alma almanaque almendra almohada alondra alpaca
alpargata altar altavoz alto altura alumno alzar amable amapola amar amargo amarillo ambar ameno
amigo amistad amplio amuleto anaquel ancho anchoa ancla andamio andar anguila anillo animal animar
anotar antena antifaz antiguo antorcha anzuelo apacible apagar apio aplaudir aprender aprendiz
apuntar arado arana arandano arbol arboleda arbusto archivo arcilla arcoiris arcon ardid ardiente
ardilla arduo arena arenque arete armadillo armadura armario armonia arnes aroma arpa arpon arquero
arrecife arreglar arriero arroyo arroz arte artesano asar asiento asteroide astilla astronauta atajo
atalaya atardecer atleta atomo atrapar atril atun audaz aurora autobus avanzar avellana avena
avenida aventura avestruz avion avisar avispa ayuda ayudar azadon azotea azucar azufre azul azulejo
bagre bahia bailar baile bajar bajo balanza balcon balde ballena ballesta balsa bambu banco bandera
banjo banquete baqueta barbacoa barco barniz barquillo barranco barrer barril barro bastidor baston
basura batalla batidora baul baya bayeta beber bebida becerro begonia bellota berenjena bergantin
berro besar beso biblioteca bicicleta bigote billete bisagra bisonte bitacora bizcocho blanco blando
bloque blusa boca bocadillo bocina boda bodega bolero bolsa bombero bombilla bonsai boquete bordar
borde borla borrador borrar bosque bota botella botijo boton boveda brasero bravo brazo breve
brillante brillar brincar brisa brocha brote brujula bucear bucle bueno buey bufalo bufanda buho
bulevar burbuja burladero burro buscar butaca buzon caballete caballo cabana cabello caber cabestro
cabildo cabra cacao cactus cadena cadete caer cafe caimito caja cajon calabaza calandria calcetin
caldero calendario calentar caleta calido caliz callar calle calmo calor calvo cama camaleon camara
camarote camelia camello caminar camino camion camisa campana campanario campo canal canario canasta
cancion candado candelabro canela cangrejo canguro canica canoa cantante cantar capa capitan capsula
capullo cara carabela caracol carambola caravana carbon cardenal cardumen carey carga cargar caricia
carnaval carpeta carreta carrusel carta cartel cartera casa casar cascabel cascada casco castana
castillo castor catalejo catedral cavar caverna cazar cazuela cebolla cebra cedro ceja celda
celebrar celeste cemento cena cenar cenefa ceniza centauro centella cepillo cercano cereza cerezo
cernicalo cerrar cerro certero cesta chaleco chalupa chamarra champu chaqueta charco charlar
chicharra chimenea chirimoya chispa chivo chocar chocolate choza ciclon cielo ciervo cigala cigarra
cine cinta cipres circo ciruela cisne citara ciudad clarinete claro claustro clavel clavija clima
cobija cobre cocina cocinar coco codo codorniz cofre coger cohete cojin colgar colibri colina collar
colmena color columna comer cometa comico comida comodo compacto compas comprar concha conchita
condor conejo confite conga consola constante contar copa copete copiar coral corazon corbata corcho
cordel cordero corneta corona corral correr cortar cortes corteza cortina corto cosecha coser
cosmico costa coyote crater crayon crear creativo crecer creer crema cristal crujiente cruzar
cuaderno cuadro cuarteto cuarzo cubo cuchara cuello cuenco cuento cuerda cuero cuervo cueva
cuidadoso cuidar culebra cultivar cumbia cumbre cumplir cuna cupula curar curioso dado dalia dama
danza danzar dardo datil decidir decorar dedal dedo dejar delantal delfin delgado denso descansar
deshielo desierto despierto destino diadema diamante diario dibujar dibujo diente diestro digno
dinero dintel directo dirigir disco discreto disfrutar divertido doblar domingo dorado dormir dragon
ducha duende dulce dulzaina duna durazno duro ebano echar eclipse eco edificio edredon eficaz
ejemplo elefante elegante elegir elote emblema embudo empanada empezar empujar enano encaje encender
encino encontrar enero engrane enorme enredadera entero entrar epico escalar escalera escarabajo
escarcha escenario escoba escoger escotilla escribir escuchar escudo esmeralda espejo esperar espeso
espiga espiral esponja esquiar esquina estable establo estandarte estanque estatua estero estrecho
estrella estuario estudiar estufa etapa eterno exacto experto explorar fabrica fabricar fanal faro
farol farolito feliz felpudo fertil festejar fideo fiel fieltro fiesta fino firmar firme flamenco
flauta flecha flexible flor florero flotar foca fogata fogon formar fosforo fragata frambuesa fresa
fresco fresno frijol frio frontera fruta fuego fuente fuerte fugaz fundar gabarra gacela gaita
galaxia galeon galleta gallina gallo galope ganar ganso garaje garbanzo gardenia garra garza gastar
gato gaucho gaviota gema gentil geranio gigante girar girasol glaciar globo golondrina gondola gordo
gorila gorra gota gozar gracioso grafito granada grande granito granja grano grillo gris gritar
grulla gruta guacamaya guadana guante guarapo guardar guayaba guiar guijarro guirnalda guitarra
gusano habano habil hablar hacha hada halago halcon hallar hamaca harina harpa hechizo heladera
helado helecho herradura hiedra hielo hierba hierro higo hilo hipocampo hoguera hoja hondo honesto
hongo hormiga hornear hornilla horno hotel huella huerto hueso huevo humilde humo huracan ibis ideal
iglesia iguana imagen imaginar iman incienso inmenso intenso inventar invitar isla jabon jacinto
jaguar jardin jarra jaula jazmin jengibre jilguero jinete jirafa joven joya joyero juego jugar
juguete junco jungla juntar justo kayak laberinto ladrillo lagarto lago lagrima laguna lamina
lampara lana lancha langosta lanza lanzar lapiz latido laurel lavanda lavar lazo lebrel leche
lechuga lechuza leer lejano lena lento leon levantar leve libre libro licuadora liebre lienzo ligero
lima limon limpiar limpio lince lindo linterna lirica lirio liso listo llama llamar llanura llave
llegar llenar lleno llevar llorar lluvia lobo lombriz loro lucero luchar lucido luciernaga luna
lunar lupa madera maduro magico magnolia malecon maleta malva manantial mandar mandarina mandolina
manejar manglar mango manso manta manzana mapa maraca marcar marea marimba mariposa marmol martillo
mascara mastil matorral mayor mazorca mecedora medalla medir mejillon mejor melon membrillo menudo
mermelada mesa meseta meteoro mezclar miel milagro mimbre mirador mirar mirlo misterioso mochila
moderno molino molusco moneda montana montar mora morado morder moreno morral mortero mosaico
mostaza motor mover muela mula muralla murcielago museo musica nabo nacar nadar naranja narciso
nariz narrar naufragio navaja navegar neblina nectar nenufar nervioso nido niebla nieve nispero
noble noche nocturno nogal nogalito nopal nube nublado nudo nuevo nuez nutria oasis observar
obsidiana ocaso oceano ocelote oculto oficina ofrecer oleaje oler olivo olla olvidar onda ordenar
oreja orquesta orquidea ortiga oruga oscuro oso ostra oveja pabellon paciente pacifico pagar pagoda
pajaro palacio palangana palenque palma palmera paloma pampa pan panal pandero panfleto pantano
pantera papagayo papaya papiro paraguas parar parcela pardo parque pasaje pasear pastel pastizal
pasto patinar patineta patio pato pavo payaso pebetero pecera pedir pegar pegaso peinar peine
pelicano pelota penacho pensar pepino pequeno pera perder peregrino perejil perfecto pergamino
periquito perla perro pesado pesca pescar pesebre petalo piano pimienta pinar pincel pinguino pino
pintar pinza piragua pirata pirinola piscina pizarra planeta plantar plantel platano plateado playa
plaza pleno plomada pluma pobre podar poema polar polen poleo polilla pollo poncho portal porton
potro pozo pradera preguntar preparar primavera prisma probar profundo prospero puente puerta puerto
pulpo pulsera pupitre puro quemar quena querer queso quetzal quinta rabano radio raiz rama rana
rapido raro rastrillo rayo rebano receta recodo recoger recordar recto red redoma redondo refugio
regalo regar reir relampago reloj remar remo remolino reparar repetir repisa respirar retama reunir
ribera rico rio roble robusto roca rocio rodar rojo romero rompeolas romper rosa rosado rubi rueda
rustico sabana saber sabio sabueso sacar sagaz sal salado salamandra salinas salsa saltar saludar
salvia sandia sano santuario sapo sardina sarten saxofon secreto secuoya seguro selva semaforo
sembrar semilla sencillo sendero sentir sereno serio serpiente servir sextante silbar silla sincero
sinfonia sirena sobrio sol solar solido soltar sombrero sombrilla sonaja sonar sonoro sonreir sopa
soplar sotano sotavento suave subir sublime sumar surgir suricata sutil taburete tamarindo tambor
tapete tapir tarima tarro taza teatro tejado tejer tejon telar telefono telescopio tenaz terraza
tesoro tetera tibio tiburon tierno tigre tijera timon tinaja tinta tiovivo tiza toalla tobogan tocar
tomar tomate tomillo torbellino tornado toro torre torreon tortilla tortuga totuma trabajar traer
tranquilo trapiche trazar trebol tren trepar trigo trineo triste trompeta trompo tropico trueno
tucan tulipan tunel turquesa umbral unico unir urbano usar util uva vaca vagon valiente valija valle
vapor vaso vela velador velero veleta veloz vendaval vender venir ventana verano verbena verde
vergel vertical vestibulo viajar vianda viejo viento vigilar vinedo vino violeta violin visitar
vitral vivaz vivir vivo volar volcan volver votar yate yegua yogur yuca yunque zafiro zaguan
zanahoria zanja zapato zarzamora zenzontle zinnia zorro zumbido zurdo
"""
WORDS: tuple[str, ...] = tuple(sorted(set(_WORDS_TEXT.split())))
SEPARATORS = ("-", ".", "_", " ")


def passphrase(words: int = 5, separator: str = "-", capitalize: bool = True, number: bool = True) -> str:
    """Frase aleatoria: 'Lince-tambor-niebla7-coral-faro'."""
    words = max(3, min(int(words), 12))
    chosen = [secrets.choice(WORDS) for _ in range(words)]
    if capitalize:
        i = secrets.randbelow(words)
        chosen[i] = chosen[i].capitalize()
    if number:
        i = secrets.randbelow(words)
        chosen[i] += str(secrets.randbelow(10))
    return separator.join(chosen)


def entropy_bits(words: int, capitalize: bool = True, number: bool = True) -> float:
    bits = words * math.log2(len(WORDS))
    if capitalize:
        bits += math.log2(words)
    if number:
        bits += math.log2(words * 10)
    return bits
